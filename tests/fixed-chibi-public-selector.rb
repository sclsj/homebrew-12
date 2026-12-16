# Positive only: legacy wrong-location selectors remain separately trusted and untouched.
require "formulary"
require "formula_installer"
abort "not standard fixed locations" unless HOMEBREW_PREFIX.to_s == "/opt/homebrew" && HOMEBREW_CELLAR.to_s == "/opt/homebrew/Cellar"
abort "not the exact named candidate" unless ARGV == ["chibi-scheme"] && Utils::Bottles.tag.to_sym == :arm64_monterey
%w[HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN].each do |key|
  abort "unreviewed override" if ENV.key?(key)
end
formula = Formulary.factory(ARGV.first, force_bottle: false)
abort "not the named Chibi recipe" unless formula.name == "chibi-scheme" && formula.pkg_version.to_s == "0.12" && !formula.local_bottle_path
bottle = formula.bottle_for_tag(Utils::Bottles.tag)
digest = "58c3ea8a8cf373fae135f508818053151fbac97dc15bee852c749ad6130836c7"
url = "https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-49847607135/chibi-scheme-0.12.arm64_monterey.bottle.tar.gz"
abort "not the measured fixed bottle" unless bottle&.cellar == "/opt/homebrew/Cellar" && bottle.resource.checksum.to_s == digest && bottle.url.to_s == url
abort "ordinary Brew refuses this location" unless bottle.compatible_locations? && FormulaInstaller.new(formula, force_bottle: false).pour_bottle?
puts "fixed-chibi-public-standard-eligible"
