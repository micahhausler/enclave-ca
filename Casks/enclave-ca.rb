# frozen_string_literal: true

cask "enclave-ca" do
  version "0.3.0"
  sha256 "ee4c66c2b1a47f007ca6132ca335d3d89db7311d84a4e312ca00d91562220f82"

  url "https://github.com/micahhausler/enclave-ca/releases/download/v#{version}/enclave-ca-#{version}-darwin-arm64.tar.gz"
  name "enclave-ca"
  desc "Offline IAM Roles Anywhere CA with its root key in the Secure Enclave"
  homepage "https://github.com/micahhausler/enclave-ca"

  depends_on arch: :arm64
  depends_on macos: :tahoe

  binary "enclave-ca"
end
