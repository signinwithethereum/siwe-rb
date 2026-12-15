# frozen_string_literal: true

# Build a Siwe::Message from a JSON test vector hash.
def build_message_from_vector(vec)
  Siwe::Message.new(
    domain: vec["domain"],
    address: vec["address"],
    uri: vec["uri"],
    chain_id: vec["chainId"],
    nonce: vec["nonce"],
    version: vec["version"],
    statement: vec["statement"],
    issued_at: vec["issuedAt"],
    expiration_time: vec["expirationTime"],
    not_before: vec["notBefore"],
    request_id: vec["requestId"],
    resources: vec["resources"]
  )
end

def verify_kwargs_for(vec)
  {
    signature: vec["signature"],
    domain: vec["domainBinding"] || vec["domain"],
    nonce: vec["matchNonce"] || vec["nonce"],
    time: vec["time"]
  }.compact
end

RSpec.describe "EOA signature verification" do
  describe "signature input formats" do
    let(:vector) { load_vectors("verification", "verification_positive").fetch("example message") }
    let(:message) { build_message_from_vector(vector) }

    it "verifies the official signature with an uppercase hex prefix" do
      signature = vector["signature"].sub("0x", "0X")
      expect(message.verify(signature: signature, domain: message.domain, nonce: message.nonce)).to be_success
    end

    it "verifies the official signature as raw binary bytes" do
      signature = [vector["signature"].delete_prefix("0x")].pack("H*")
      expect(message.verify(signature: signature, domain: message.domain, nonce: message.nonce)).to be_success
    end
  end

  describe "verification_positive vectors" do
    load_vectors("verification", "verification_positive").each do |name, vec|
      it name do
        msg = build_message_from_vector(vec)
        expect { msg.verify!(**verify_kwargs_for(vec)) }.not_to raise_error
      end
    end
  end

  describe "verification_negative vectors" do
    load_vectors("verification", "verification_negative").each do |name, vec|
      it name do
        expect do
          msg = build_message_from_vector(vec)
          msg.verify!(**verify_kwargs_for(vec))
        end.to raise_error(Siwe::Error)
      end
    end
  end

  describe "Siwe.configure" do
    after { Siwe.reset_config! }

    it "sets a global config" do
      Siwe.configure do |c|
        c.rpc_url = "https://example.com"
      end
      expect(Siwe.config.rpc_url).to eq("https://example.com")
    end

    it "uses custom adapter via per-call config" do
      fake_adapter = Class.new do
        def verify_message(_msg, _sig) = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
      end.new
      cfg = Siwe::Config.new(adapter: fake_adapter)

      msg = Siwe::Message.new(
        domain: "example.com",
        address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        uri: "https://example.com",
        chain_id: 1,
        nonce: "abcd1234",
        issued_at: "2024-01-01T00:00:00Z"
      )
      expect do
        msg.verify!(signature: "0xdeadbeef", domain: "example.com", nonce: "abcd1234", config: cfg)
      end.not_to raise_error
    end
  end

  describe "parameter validation" do
    let(:msg) do
      Siwe::Message.new(
        domain: "example.com",
        address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        uri: "https://example.com",
        chain_id: 1,
        nonce: "abcd1234",
        issued_at: "2024-01-01T00:00:00Z"
      )
    end

    it "raises :invalid_params for a nil signature (not :invalid_signature)" do
      expect do
        msg.verify!(signature: nil, domain: "example.com", nonce: "abcd1234")
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:invalid_params) }
    end

    it "raises :invalid_params for an empty signature" do
      expect do
        msg.verify!(signature: "", domain: "example.com", nonce: "abcd1234")
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:invalid_params) }
    end

    it "raises :missing_domain when domain is omitted" do
      expect do
        msg.verify!(signature: "0xdeadbeef", domain: "", nonce: "abcd1234")
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:missing_domain) }
    end

    it "raises :missing_nonce when nonce is omitted" do
      expect do
        msg.verify!(signature: "0xdeadbeef", domain: "example.com", nonce: "")
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:missing_nonce) }
    end

    it "raises :missing_uri in strict mode without a uri arg" do
      expect do
        msg.verify!(signature: "0xdeadbeef", domain: "example.com", nonce: "abcd1234", strict: true)
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:missing_uri) }
    end

    it "raises :missing_chain_id in strict mode without a chain_id arg" do
      expect do
        msg.verify!(signature: "0xdeadbeef", domain: "example.com", nonce: "abcd1234",
                    uri: "https://example.com", strict: true)
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:missing_chain_id) }
    end
  end

  describe "timestamp validation" do
    let(:vector) { load_vectors("verification", "verification_positive").fetch("example message") }
    let(:params) { verify_kwargs_for(vector) }

    %w[issuedAt expirationTime notBefore].each do |field|
      it "validates the current #{field} before signature recovery" do
        stamp = +"2024-02-29T12:00:00Z"
        msg = build_message_from_vector(vector.merge(field => stamp))
        expect(Siwe.config.adapter).not_to receive(:verify_message)
        ["not-a-date", "2024-02-30T12:00:00Z", "2024-02-29T12:00:00Z\n ", ""].each do |invalid|
          stamp.replace(invalid)
          expect(msg.verify(**params).error.type).to eq(:invalid_time_format)
        end
      end

      it "rejects a boolean #{field} at construction" do
        expect { build_message_from_vector(vector.merge(field => false)) }.to raise_error(Siwe::Error)
      end
    end

    it "rejects invalid explicit clocks" do
      msg = build_message_from_vector(vector)
      [false, 0, "", "2024-02-30T12:00:00Z", "2016-12-31T23:59:60Z"].each do |invalid|
        expect(msg.verify(**params, time: invalid).error.type).to eq(:invalid_time_format)
      end
    end

    it "includes the start of the validity interval with a timezone offset" do
      msg = build_message_from_vector(vector.merge("notBefore" => "2024-02-29T13:00:00+01:00"))
      adapter = double(verify_message: msg.address)
      config = Siwe::Config.new(adapter: adapter)
      expect(msg.verify(**params, time: "2024-02-29T12:00:00Z", config: config)).to be_success
    end

    it "preserves fractional bounds and lowercase time delimiters" do
      msg = build_message_from_vector(vector.merge("notBefore" => "2024-02-29t12:00:00.0000000001z",
                                                   "expirationTime" => "2024-02-29T13:00:00.0000000002+01:00"))
      config = Siwe::Config.new(adapter: double(verify_message: msg.address))
      check = ->(time) { msg.verify(**params, time: time, config: config) }
      expect(check.call("2024-02-29T12:00:00Z").error.type).to eq(:not_yet_valid_message)
      expect(check.call("2024-02-29T12:00:00.0000000001Z")).to be_success
      expect(check.call("2024-02-29T12:00:00.0000000002Z").error.type).to eq(:expired_message)
    end
  end

  describe "expiration boundary" do
    let(:msg) do
      Siwe::Message.new(
        domain: "example.com",
        address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        uri: "https://example.com",
        chain_id: 1,
        nonce: "abcd1234",
        issued_at: "2024-01-01T00:00:00Z",
        expiration_time: "2024-06-01T00:00:00Z"
      )
    end

    it "rejects at the exact expiration instant (matches TS/Python/Rust)" do
      expect do
        msg.verify!(signature: "0xdeadbeef", domain: "example.com",
                    nonce: "abcd1234", time: "2024-06-01T00:00:00Z")
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:expired_message) }
    end

    it "rejects after the expiration instant" do
      expect do
        msg.verify!(signature: "0xdeadbeef", domain: "example.com",
                    nonce: "abcd1234", time: "2024-06-01T00:00:00.001Z")
      end.to raise_error(Siwe::Error) { |e| expect(e.type).to eq(:expired_message) }
    end
  end
end
