# Standalone native Brew test-network negative control. Does not run mpg123.
require "digest"
require "formulary"
require "sandbox"
require "utils/bottles"
require "socket"
require "rbconfig"
require "tmpdir"

def refuse
  abort "mpg123-native-test-network-control-refused"
end

refuse unless Sandbox.available? && File.executable?("/usr/bin/sandbox-exec") &&
  !ENV.key?("HOMEBREW_NO_SANDBOX")
refuse unless HOMEBREW_PREFIX.to_s == "/opt/homebrew" &&
  HOMEBREW_CELLAR.to_s == "/opt/homebrew/Cellar" && Utils::Bottles.tag.to_sym == :arm64_monterey
formula = Formulary.factory("homebrew/core/mpg123", force_bottle: false)
recipe = Pathname("/opt/homebrew/Library/Taps/homebrew/homebrew-core/Formula/m/mpg123.rb")
refuse unless formula.name == "mpg123" && formula.pkg_version.to_s == "1.34.1" &&
  formula.tap&.name == "homebrew/core" && formula.path.realpath == recipe &&
  Digest::SHA256.file(recipe).hexdigest == "251d74b664e9ef7d1b758f1d6d5682faea0b896d1053f0703cdf7555d74bc8ca"
refuse unless %w[BUILD POSTINSTALL TEST].all? { |phase| ENV["HOMEBREW_FORMULA_#{phase}_NETWORK"] == "deny" } &&
  %i[build postinstall test].all? { |phase| formula.class.network_access_allowed?(phase) == false }

listener = TCPServer.new("127.0.0.1", 0)
listener.close_on_exec = true
port = listener.addr[1]
positive = lambda do
  io = Socket.tcp("127.0.0.1", port, connect_timeout: 3)
  begin
    listener.accept_nonblock.close
  ensure
    io.close
  end
rescue SystemCallError, IOError
  refuse
end
positive.call
body = <<~'RUBY_CHILD'
  begin
    Socket.tcp("127.0.0.1", Integer(ARGV.fetch(0), 10), connect_timeout: 3).close
  rescue Errno::EACCES, Errno::EPERM
    puts "mpg123-native-tcp-eperm"
    exit 0
  rescue SystemCallError, IOError
    exit 72
  else
    exit 73
  end
RUBY_CHILD
Dir.mktmpdir("mpg123-native-test-network") do |testdir|
  sandbox = Sandbox.new
  # Same deny plus testpath allowance as pinned Brew dev-cmd/test.rb.
  sandbox.deny_all_network
  sandbox.allow_network(path: Pathname(testdir), type: :subpath)
  sandbox.run(RbConfig.ruby, "--disable=gems", "-rsocket", "-e", body, "--", port.to_s, passthrough_stdin: false)
end
positive.call
listener.close
puts "mpg123-native-test-loopback-denied"
