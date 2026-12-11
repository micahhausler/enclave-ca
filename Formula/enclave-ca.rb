class EnclaveCa < Formula
  desc "Offline IAM Roles Anywhere CA with its root key in the Secure Enclave"
  homepage "https://github.com/micahhausler/enclave-ca"
  url "https://github.com/micahhausler/enclave-ca/releases/download/v0.2.0/enclave-ca-0.2.0.tar.gz"
  sha256 "aa0e54759fe7613e7da0e179849ea33635686be2ec67174efea6ea5e3fd1f023"
  license "Apache-2.0"
  head "https://github.com/micahhausler/enclave-ca.git", branch: "main"

  depends_on xcode: ["26.0", :build]
  depends_on arch: :arm64
  depends_on macos: :tahoe

  def install
    system "swift", "build", "--disable-sandbox", "-c", "release"
    bin.install ".build/release/enclave-ca"
  end

  test do
    assert_equal "enclave-ca #{version}", shell_output("#{bin}/enclave-ca --version").strip
  end
end
