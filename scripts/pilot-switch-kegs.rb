# Test-only version switching using the exact legacy Homebrew Keg API.
# No --overwrite, no deletion of kegs; never run on a personal installation.
require "json"
require "keg"
require "pathname"

# Brew 4.4.17 filters the environment before starting Ruby. The workflow
# separately checks RUNNER_ENVIRONMENT in the shell before changing kegs.
checks = {
  "GitHub Actions" => ENV["GITHUB_ACTIONS"] == "true",
  "verified hosted runner" => ENV["HOMEBREW_MONTEREY_PILOT_RUNNER"] == "github-hosted",
  "prefix" => HOMEBREW_PREFIX.to_s == "/opt/homebrew",
  "Cellar" => HOMEBREW_CELLAR.to_s == "/opt/homebrew/Cellar",
  "Monterey target" => ENV["HOMEBREW_FAKE_MACOS"] == "12.0",
}
failed = checks.reject { |_name, valid| valid }.keys
unless failed.empty?
  warn "::error title=Disposable CI guard::Failed checks: #{failed.join(", ")}"
  abort "Disposable hosted CI only"
end

phase = ENV["HOMEBREW_MONTEREY_PILOT_SWITCH"]
abort "Unsupported phase" unless ["rollback", "restore"].include?(phase)
old = JSON.parse(File.read("baseline/expected.json"))
new = JSON.parse(File.read("overlay/expected.json"))
order = %w[xz lz4 oniguruma zstd squashfs jq brotli]
order.reverse! if phase == "rollback"
# Validate all seven version transitions before changing anything.
switches = order.map do |name|
  from, to = phase == "rollback" ? [new, old] : [old, new]
  source = Keg.new(HOMEBREW_CELLAR/name/from.fetch(name).fetch("version"))
  target = Keg.new(HOMEBREW_CELLAR/name/to.fetch(name).fetch("version"))
  abort "Unexpected active keg #{name}" unless source.optlinked? && source.linked?
  abort "Target unexpectedly linked #{name}" if target.optlinked? || target.linked?
  [name, source, target]
end
switches.each do |name, source, target|
  source.lock { source.unlink }
  target.lock { target.link }
  abort "Link switch failed #{name}" unless target.optlinked? && target.linked?
  # Keg#path is protected in Brew 4.4.17; its public to_s returns the path.
  puts "#{phase}: #{name} -> #{target}"
end
