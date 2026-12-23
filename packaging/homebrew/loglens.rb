class Loglens < Formula
  desc "Local AI log analyzer that explains what is wrong in plain words"
  homepage "https://github.com/LoglensAI/LogLens-AI"
  version "0.13.0"
  license :cannot_represent # PolyForm Shield 1.0.0

  on_macos do
    # Apple Silicon only. Macs with Intel: `pipx install loglensai`.
    on_arm do
      url "https://github.com/LoglensAI/LogLens-AI/releases/download/v0.13.0/loglens-macos-arm64.tar.gz"
      sha256 "REPLACED_BY_CI_ARM64"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/LoglensAI/LogLens-AI/releases/download/v0.13.0/loglens-linux-x86_64.tar.gz"
      sha256 "REPLACED_BY_CI_LINUX"
    end
  end

  def install
    # Homebrew has already gone into the only folder of the archive, `loglens/`.
    libexec.install Dir["*"]
    bin.write_exec_script libexec/"loglens"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/loglens version")
  end
end
