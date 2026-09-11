# frozen_string_literal: true

require "digest/keccak"
require "openssl"

module Siwe
  # Ethereum cryptographic and encoding helpers. Signature recovery handles
  # only public inputs and uses Ruby's OpenSSL bindings for secp256k1 operations.
  module Crypto
    module_function

    class SignatureError < StandardError; end

    HEX_ADDRESS = /\A0x[0-9a-fA-F]{40}\z/
    HEX_SIGNATURE = /\A(?:0[xX])?([0-9a-fA-F]{64})([0-9a-fA-F]{64})([0-9a-fA-F]{2})\z/
    SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

    def keccak256(data)
      Digest::Keccak.new(256).digest(data)
    end

    def eip191_hash(message)
      keccak256("\x19Ethereum Signed Message:\n#{message.bytesize}".b + message.b)
    end

    def recover_address(message, signature)
      public_key = recover_public_key(eip191_hash(message), signature)
      checksum_address("0x#{bin_to_hex(keccak256(public_key.byteslice(1, 64)).byteslice(-20, 20))}")
    end

    def recover_public_key(digest, signature)
      raise SignatureError, "digest must be exactly 32 bytes" unless digest&.bytesize == 32

      r, s, parity = parse_signature(signature)
      group = OpenSSL::PKey::EC::Group.new("secp256k1")
      recovery_point = recovery_point(group, r, parity)
      order = group.order
      # ECDSA recovery: Q = r^-1 * (sR - zG).
      digest_integer = digest.unpack1("H*").to_i(16)
      signed_recovery_point = recovery_point.mul(OpenSSL::BN.new(s.to_s))
      inverse_message_point = group.generator.mul(OpenSSL::BN.new((-digest_integer % SECP256K1_ORDER).to_s))
      inverse_r = OpenSSL::BN.new(r.to_s).mod_inverse(order)
      public_key = signed_recovery_point.add(inverse_message_point).mul(inverse_r)
      raise SignatureError, "could not recover a valid secp256k1 public key" if public_key.infinity?

      public_key.to_octet_string(:uncompressed)
    rescue OpenSSL::PKey::EC::Point::Error => e
      raise SignatureError, e.message
    end

    def parse_signature(signature)
      # eth historically accepted raw 65-byte signatures as well as hex.
      signature = bin_to_hex(signature) if signature.is_a?(String) && signature.bytesize == 65
      match = HEX_SIGNATURE.match(signature.to_s.b)
      raise SignatureError, "signature must be exactly 65 bytes" unless match

      r, s, recovery = match.captures.map { |hex| hex.to_i(16) }
      unless r.positive? && r < SECP256K1_ORDER && s.positive? && s < SECP256K1_ORDER
        raise SignatureError, "signature values are outside the secp256k1 scalar field"
      end

      [r, s, recovery_id(recovery)]
    end
    private_class_method :parse_signature

    def recovery_point(group, scalar, recovery_id)
      # personal_sign has one parity bit; its x coordinate is r. OpenSSL
      # decompresses and validates the point (secp256k1 has cofactor 1).
      encoded = [2 + recovery_id].pack("C") + [scalar.to_s(16).rjust(64, "0")].pack("H*")
      point = OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new(encoded, 2))
      raise SignatureError, "signature recovery point is not on secp256k1" unless point.on_curve?

      point
    end
    private_class_method :recovery_point

    def checksum_address(address)
      return nil unless HEX_ADDRESS.match?(address.to_s)

      hex = remove_hex_prefix(address).downcase
      hash = bin_to_hex(keccak256(hex))
      checksummed = hex.chars.each_with_index.map do |character, index|
        character.match?(/[a-f]/) && hash[index].to_i(16) >= 8 ? character.upcase : character
      end.join
      "0x#{checksummed}"
    end

    def abi_encode_validator_args(address, digest, signature)
      raise ArgumentError, "invalid Ethereum address" unless HEX_ADDRESS.match?(address.to_s)
      raise ArgumentError, "digest must be 32 bytes" unless digest&.bytesize == 32

      signature_bytes = hex_to_bin(signature)
      address_word = remove_hex_prefix(address).downcase.rjust(64, "0")
      digest_word = bin_to_hex(digest)
      offset_word = 96.to_s(16).rjust(64, "0")
      length_word = signature_bytes.bytesize.to_s(16).rjust(64, "0")
      padded_signature = bin_to_hex(signature_bytes).ljust(((signature_bytes.bytesize + 31) / 32) * 64, "0")

      "#{address_word}#{digest_word}#{offset_word}#{length_word}#{padded_signature}"
    end

    def hex_to_bin(hex)
      normalized = remove_hex_prefix(hex.to_s)
      unless normalized.length.even? && normalized.match?(/\A[0-9a-fA-F]*\z/)
        raise ArgumentError, "invalid hexadecimal value"
      end

      [normalized].pack("H*")
    end

    def bin_to_hex(binary)
      binary.unpack1("H*")
    end

    def remove_hex_prefix(value)
      value.start_with?("0x", "0X") ? value[2..] : value
    end

    def recovery_id(value)
      case value
      when 0, 1 then value
      when 27, 28 then value - 27
      # Preserve eth.rb's historical default-chain behavior for EIP-155-style
      # v values, even though personal_sign normally emits 0/1 or 27/28.
      when 37, 38 then value - 37
      else
        raise SignatureError, "invalid signature recovery byte #{value}"
      end
    end
    private_class_method :recovery_id
  end
end
