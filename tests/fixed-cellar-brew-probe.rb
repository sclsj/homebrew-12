# Ordinary legacy selection test only. Never fetches or pours the synthetic bottle.
require "formulary"
require "formula_installer"

expected_prefix = ENV.fetch("HOMEBREW_FIXED_FIXTURE_EXPECTED_PREFIX")
expected_cellar = ENV.fetch("HOMEBREW_FIXED_FIXTURE_EXPECTED_CELLAR")
expected_pour = ENV.fetch("HOMEBREW_FIXED_FIXTURE_EXPECT_POUR") == "yes"
abort "Unexpected actual Homebrew prefix" unless HOMEBREW_PREFIX.to_s == expected_prefix
abort "Unexpected actual Homebrew Cellar" unless HOMEBREW_CELLAR.to_s == expected_cellar
abort "Relocation override is not allowed" if ENV["HOMEBREW_RELOCATE_BUILD_PREFIX"].present?
abort "Unexpected bottle tag" unless Utils::Bottles.tag.to_sym == :arm64_monterey

formula = Formulary.factory(ENV.fetch("HOMEBREW_FIXED_FIXTURE_RECIPE"), force_bottle: false)
abort "Unexpected formula" unless formula.name == "ncurses" && formula.pkg_version.to_s == "6.6"
abort "Local bottle exception must be absent" if formula.local_bottle_path
bottle = formula.bottle_for_tag(Utils::Bottles.tag)
abort "Fixed Cellar was not preserved" unless bottle&.cellar == "/opt/homebrew/Cellar"
abort "Changed fixture checksum" unless bottle.resource.checksum.to_s == ENV.fetch("HOMEBREW_FIXED_FIXTURE_DIGEST")
abort "Unexpected fixture URL" unless bottle.url.to_s == "http://127.0.0.1:8765/ncurses-6.6.arm64_monterey.bottle.tar.gz"
ordinary = FormulaInstaller.new(formula, force_bottle: false)
abort "Unexpected ordinary bottle decision" unless ordinary.pour_bottle? == expected_pour
puts "Ordinary Brew selection: #{ordinary.pour_bottle?}; prefix #{HOMEBREW_PREFIX}; Cellar #{HOMEBREW_CELLAR}"
