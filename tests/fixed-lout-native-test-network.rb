# Run only on the existing disposable-host proof workflow using exact Homebrew.
require "digest"
require "formulary"
require "sandbox"
require "utils/bottles"
require "socket"
require "rbconfig"

def refuse(code)
  warn "LOUT_NATIVE_NETWORK_FAIL=#{code}"
  exit 1
end

abort unless ARGV.length == 1 && ARGV[0].match?(/\A[a-f0-9]{64}\z/)
refuse("native-sandbox-unavailable") unless Sandbox.available? && File.executable?("/usr/bin/sandbox-exec")
refuse("native-formula-identity-mismatch") unless HOMEBREW_PREFIX.to_s == "/opt/homebrew" &&
  HOMEBREW_CELLAR.to_s == "/opt/homebrew/Cellar" && Utils::Bottles.tag.to_sym == :arm64_monterey
formula = Formulary.factory("lout", force_bottle: false)
recipe = Pathname("/opt/homebrew/Library/Taps/homebrew/homebrew-core/Formula/l/lout.rb")
refuse("native-formula-identity-mismatch") unless
  formula.name == "lout" && formula.pkg_version.to_s == "3.43.5" && formula.tap&.name == "homebrew/core" &&
  formula.path.realpath == recipe && Digest::SHA256.file(recipe).hexdigest == ARGV[0]
refuse("native-test-policy-not-deny") unless ENV["HOMEBREW_FORMULA_TEST_NETWORK"] == "deny" &&
  formula.class.network_access_allowed?(:test) == false

# Host-local disposable listener only, no external request or test-package edits.
# A refused connection to a live socket proves more than a proxy setting or a
# connection-refused-to-closed-port test. Do not accept arbitrary errno.
listener = TCPServer.new("127.0.0.1", 0)
listener.close_on_exec = true
port = listener.addr[1]
verify_loopback = lambda do
  io = Socket.tcp("127.0.0.1", port, connect_timeout: 3)
  begin
    listener.accept_nonblock.close
  ensure
    io.close
  end
rescue SystemCallError, IOError
  refuse("control-loopback-unavailable")
end
verify_loopback.call

body = <<~'RUBY_CHILD'
  port = Integer(ARGV.fetch(0), 10)
  begin
    socket = Socket.tcp("127.0.0.1", port, connect_timeout: 3)
  rescue Errno::EACCES, Errno::EPERM
    puts "LOUT_NATIVE_LOOPBACK_PERMISSION_DENIED"
    exit 0
  rescue SystemCallError, IOError
    warn "LOUT_NATIVE_NETWORK_FAIL=control-loopback-ambiguous"
    exit 72
  else
    socket.close
    warn "LOUT_NATIVE_NETWORK_FAIL=control-loopback-network-permitted"
    exit 73
  end
RUBY_CHILD

# Same pinned Sandbox implementation and same deny_all_network primitive as
# dev-cmd/test.rb. This invokes the native sandbox once, not nested.
sandbox = Sandbox.new
sandbox.deny_all_network
sandbox.run(RbConfig.ruby, "--disable=gems", "-rsocket", "-e", body, "--", port.to_s)
verify_loopback.call
listener.close
puts "LOUT_NATIVE_NETWORK_CANARY_COMPLETE #{ARGV[0]}"
