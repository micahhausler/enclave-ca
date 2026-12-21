class EnclaveCa < Formula
  desc "Offline IAM Roles Anywhere CA with its root key in the Secure Enclave"
  homepage "https://github.com/micahhausler/enclave-ca"
  url "https://github.com/micahhausler/enclave-ca/releases/download/v0.2.1/enclave-ca-0.2.1.tar.gz"
  sha256 "5092759814c7c8abcf1d99e6728543b3e6b559f5d896c758923b30ddd11e6a31"
  license "Apache-2.0"
  head "https://github.com/micahhausler/enclave-ca.git", branch: "main"

  depends_on xcode: ["26.0", :build]
  depends_on arch: :arm64
  depends_on macos: :tahoe

  def install
    # Homebrew's clang shim fails under SwiftPM 6.4.4.
    ENV.delete("CC")
    system "swift", "build", "--disable-sandbox", "-c", "release"
    bin.install ".build/release/enclave-ca"
  end

  test do
    assert_equal "enclave-ca #{version}", shell_output("#{bin}/enclave-ca --version").strip
  end
end
