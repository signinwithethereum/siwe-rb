# frozen_string_literal: true

# End-to-end smoke test: runs against the gem as installed from the .gem file
# (no Bundler, no bundle exec). Exits non-zero on any failure.
# Used by the `package` CI job.

require "siwe"

def assert(label, condition, detail = nil)
  if condition
    puts "ok    #{label}"
  else
    suffix = detail ? " — #{detail}" : ""
    puts "FAIL  #{label}#{suffix}"
    exit 1
  end
end

assert "Siwe::VERSION is a string", Siwe::VERSION.is_a?(String)
assert "Siwe.generate_nonce", Siwe.generate_nonce.match?(/\A[a-zA-Z0-9]{17}\z/)

# Official EIP-4361 verification fixture; no signing library is required.
msg = Siwe::Message.new(
  domain: "siwe.xyz",
  address: "0xAE9aA90F1a627c7a20783AF9e8747fCFEDEFAd03",
  uri: "https://siwe.xyz",
  chain_id: 1,
  nonce: "bTyXgcQxn2htgkjJn",
  issued_at: "2022-01-27T17:09:38.578Z",
  expiration_time: "2100-01-07T14:31:43.952Z",
  statement: "Sign In with Ethereum Example Statement"
)

text = msg.prepare_message
assert "prepare_message returns String", text.is_a?(String)
assert "prepare_message starts with header", text.start_with?("siwe.xyz wants you to sign in")

reparsed = Siwe::Message.parse(text)
assert "parse round-trip equality", reparsed == msg

top_level_parse = Siwe.parse(text)
assert "Siwe.parse top-level alias", top_level_parse == msg

sig = "0x7fcf011b4dff0a6024ce6cea93dcd0ebc4592f43e7685e174d4d3d4a1f942ed7" \
      "5bbf5358841924dc8e1b261f750dfec5dbcc0aad9a3d9439f1e5c4d59d7d98a81c"
response = msg.verify(signature: sig, domain: msg.domain, nonce: msg.nonce)
assert "verify returns Siwe::Response", response.is_a?(Siwe::Response)
assert "verify success", response.success?

bad = msg.verify(signature: sig, domain: "wrong.com", nonce: msg.nonce)
assert "verify mismatch returns failure", bad.failure?
assert "verify mismatch carries Siwe::Error", bad.error.is_a?(Siwe::Error)
assert "verify mismatch type", bad.error.type == :domain_mismatch

eip6492_sig = "0xdead#{Siwe::Eip6492::MAGIC_SUFFIX}"
assert "Siwe::Eip6492.signature?", Siwe::Eip6492.signature?(eip6492_sig)
assert "Siwe.eip6492_signature? top-level alias", Siwe.eip6492_signature?(eip6492_sig)

assert "eth is not activated", !Gem.loaded_specs.key?("eth")
assert "rbsecp256k1 is not activated", !Gem.loaded_specs.key?("rbsecp256k1")

puts "all smoke tests passed"
