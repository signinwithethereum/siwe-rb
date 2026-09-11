# frozen_string_literal: true

require_relative "crypto"

module Siwe
  module Adapter
    # Recover the signer using Ruby's OpenSSL bindings and Keccak.
    # A custom adapter implements #verify_message(message, signature), returns
    # an EIP-55 address, and raises Crypto::SignatureError for invalid signatures.
    class OpenSSL
      def verify_message(message, signature)
        Crypto.recover_address(message, signature)
      end
    end

    DEFAULT = OpenSSL.new
  end
end
