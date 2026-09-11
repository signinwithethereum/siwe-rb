# frozen_string_literal: true

RSpec.describe Siwe::Crypto do
  let(:vector) { load_vectors("verification", "verification_positive").fetch("example message") }
  let(:message) do
    Siwe::Message.new(
      domain: vector["domain"], address: vector["address"], uri: vector["uri"],
      chain_id: vector["chainId"], nonce: vector["nonce"], issued_at: vector["issuedAt"],
      statement: vector["statement"], expiration_time: vector["expirationTime"]
    ).prepare_message
  end
  let(:signature) { vector.fetch("signature") }

  describe ".recover_address" do
    it "accepts prefixed and unprefixed signatures and supported recovery-byte conventions" do
      [1, 28, 38].each do |v|
        sig = signature[0...-2] + format("%02x", v)
        expect(described_class.recover_address(message, sig)).to eq(vector["address"])
        expect(described_class.recover_address(message, sig.delete_prefix("0x"))).to eq(vector["address"])
      end
    end

    it "accepts the corresponding high-s signature, as Ethereum message recovery does" do
      s = signature[66, 64].to_i(16)
      alternate = "#{signature[0, 66]}#{format("%064x", described_class::SECP256K1_ORDER - s)}1b"
      expect(described_class.recover_address(message, alternate)).to eq(vector["address"])
    end

    it "does not recover the claimed signer from a changed message" do
      expect(described_class.recover_address("#{message}!", signature)).not_to eq(vector["address"])
    end

    it "rejects malformed signatures and unsupported recovery bytes" do
      [nil, "", "0xdeadbeef", "#{signature}00", signature.sub("7", "z"),
       "#{signature[0...-2]}ff", "#{signature[0...-2]}02"].each do |sig|
        expect { described_class.recover_address(message, sig) }.to raise_error(described_class::SignatureError)
      end
    end

    it "rejects zero and out-of-range r and s values" do
      [0, described_class::SECP256K1_ORDER].each do |invalid|
        [[invalid, 1], [1, invalid]].each do |r, s|
          sig = format("%<r>064x%<s>064x1b", r: r, s: s)
          expect { described_class.recover_address(message, sig) }.to raise_error(described_class::SignatureError)
        end
      end
    end
  end

  describe ".recover_public_key" do
    it "propagates unavailable secp256k1 support as an OpenSSL configuration error" do
      allow(OpenSSL::PKey::EC::Group).to receive(:new).with("secp256k1")
                                                      .and_raise(OpenSSL::PKey::EC::Group::Error, "unsupported curve")
      expect do
        described_class.recover_address(message, signature)
      end.to raise_error(OpenSSL::PKey::EC::Group::Error, "unsupported curve")
    end

    it "maps an invalid compressed recovery point to a signature error" do
      # x = 5 has no secp256k1 curve point.
      signature = format("%<r>064x%<s>064x1b", r: 5, s: 1)
      expect do
        described_class.recover_public_key("\x00" * 32, signature)
      end.to raise_error(described_class::SignatureError)
    end

    it "rejects a digest of the wrong length" do
      [nil, "", "a" * 31, "a" * 33].each do |digest|
        expect { described_class.recover_public_key(digest, signature) }.to raise_error(described_class::SignatureError)
      end
    end

    it "recovers independently generated OpenSSL public keys from random signatures" do
      32.times do
        key = OpenSSL::PKey::EC.generate("secp256k1")
        digest = OpenSSL::Random.random_bytes(32)
        r, s = OpenSSL::ASN1.decode(key.sign_raw(nil, digest)).value.map { |part| part.value.to_i }
        expected = key.public_key.to_octet_string(:uncompressed)
        candidates = [27, 28].map do |v|
          described_class.recover_public_key(digest, format("%<r>064x%<s>064x%<v>02x", r: r, s: s, v: v))
        end
        expect(candidates.count(expected)).to eq(1)
      end
    end

    it "rejects a recovered key at infinity" do
      generator = OpenSSL::PKey::EC::Group.new("secp256k1").generator.to_octet_string(:uncompressed)
      r = generator.byteslice(1, 32).unpack1("H*").to_i(16)
      digest = ["1".rjust(64, "0")].pack("H*")
      sig = format("%<r>064x%<s>064x1b", r: r, s: 1)
      expect { described_class.recover_public_key(digest, sig) }.to raise_error(
        described_class::SignatureError, /valid secp256k1 public key/
      )
    end
  end

  describe ".eip191_hash" do
    it "uses the byte length of a UTF-8 message" do
      expected = described_class.keccak256("\x19Ethereum Signed Message:\n2é".b)
      expect(described_class.eip191_hash("é")).to eq(expected)
    end

    it "hashes binary and non-ASCII-compatible strings as bytes" do
      utf16 = "hello".encode("UTF-16LE")
      expect(described_class.eip191_hash(utf16)).to eq(described_class.eip191_hash(utf16.b))
      expected = described_class.keccak256("\x19Ethereum Signed Message:\n1".b + "\xff".b)
      expect(described_class.eip191_hash("\xff".b)).to eq(expected)
    end
  end

  describe ".checksum_address" do
    # https://eips.ethereum.org/EIPS/eip-55
    %w[
      0x52908400098527886E0F7030069857D2E4169EE7
      0x8617E340B3D01FA5F11F306F4090FD50E238070D
      0xde709f2102306220921060314715629080e2fb77
      0x27b1fdb04752bbc536007a920d24acb045561c26
      0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
      0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359
      0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB
      0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb
    ].each do |address|
      it "matches the EIP-55 vector #{address}" do
        expect(described_class.checksum_address(address.downcase)).to eq(address)
      end
    end
  end

  describe ".abi_encode_validator_args" do
    it "encodes lengths and padding at dynamic-byte boundaries" do
      [0, 1, 31, 32, 33, 65].each do |length|
        args = described_class.abi_encode_validator_args(vector["address"], "\x11" * 32, "ab" * length)
        words = args.scan(/.{64}/)
        expect(words[0]).to eq(vector["address"].delete_prefix("0x").downcase.rjust(64, "0"))
        expect(words[1]).to eq("11" * 32)
        expect(words[2].to_i(16)).to eq(96)
        expect(words[3].to_i(16)).to eq(length)
        expect(words.drop(4).join).to eq(("ab" * length).ljust(((length + 31) / 32) * 64, "0"))
      end
    end

    it "rejects invalid hex, addresses and digest sizes" do
      %w[0xz1 abc].each do |sig|
        expect do
          described_class.abi_encode_validator_args(vector["address"], "\x11" * 32, sig)
        end.to raise_error(ArgumentError)
      end
      expect do
        described_class.abi_encode_validator_args("invalid", "\x11" * 32, "ab")
      end.to raise_error(ArgumentError)
      expect do
        described_class.abi_encode_validator_args(vector["address"], "\x11", "ab")
      end.to raise_error(ArgumentError)
    end
  end
end
