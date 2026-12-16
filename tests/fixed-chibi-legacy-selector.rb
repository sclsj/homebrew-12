phase = "load-ruby"
begin
  # Query the actual pinned Brew installer predicate; never fetch or install.
  phase = "load-ruby"
  require "json"
  require "formulary"
  require "formula_installer"
  
  phase = "check-location"
  phase = "read-prefix"
  prefix = ENV.fetch("CHIBI_PROOF_EXPECT_PREFIX")
  phase = "read-cellar"
  cellar = ENV.fetch("CHIBI_PROOF_EXPECT_CELLAR")
  phase = "read-choice"
  expected = ENV.fetch("CHIBI_PROOF_EXPECT_POUR")
  phase = "check-choice"
  abort "Expected explicit yes/no ordinary eligibility" unless %w[yes no].include?(expected)
  phase = "check-actual-location"
  abort "Wrong actual Brew prefix or Cellar" unless HOMEBREW_PREFIX.to_s == prefix && HOMEBREW_CELLAR.to_s == cellar
  phase = "check-overrides"
  %w[HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN].each do |key|
    abort "Unapproved environment override: #{key}" if ENV.key?(key)
  end
  phase = "target-tag"
  abort "Incorrect resolved target" unless Utils::Bottles.tag.to_sym == :arm64_monterey
  
  phase = "formulary"
  recipe = ENV.fetch("CHIBI_PROOF_RECIPE")
  formula = Formulary.factory(recipe, force_bottle: false)
  abort "Wrong formula/version" unless formula.name == "chibi-scheme" && formula.pkg_version.to_s == "0.12"
  abort "Local bottle exception must be absent" if formula.local_bottle_path
  phase = "select-bottle"
  bottle = formula.bottle_for_tag(Utils::Bottles.tag)
  sha = "58c3ea8a8cf373fae135f508818053151fbac97dc15bee852c749ad6130836c7"
  url = "http://127.0.0.1:8765/chibi-scheme-0.12.arm64_monterey.bottle.tar.gz"
  phase = "pin-bottle"
  abort "Original fixed Cellar/digest/URL changed" unless bottle&.cellar == "/opt/homebrew/Cellar" &&
    bottle.resource.checksum.to_s == sha && bottle.url.to_s == url
  phase = "installer"
  ordinary = FormulaInstaller.new(formula, force_bottle: false)
  phase = "eligibility"
  expected_decision = expected == "yes"
  abort "Wrong location-specific bottle decision" unless bottle.compatible_locations? == expected_decision &&
    ordinary.pour_bottle? == expected_decision
  phase = "proof-json"
  puts JSON.generate(formula: formula.name, version: formula.pkg_version.to_s, prefix: prefix,
                     cellar: cellar, archive_sha256: sha, url: url, metadata_cellar: bottle.cellar,
                     bottle_eligible: expected_decision)
rescue StandardError, ScriptError, SystemExit => e
  family = [KeyError, NameError, NoMethodError, TypeError, ArgumentError, LoadError, SystemExit].include?(e.class) ? e.class.name : "OtherError"
  warn "CHIBI_SELECTOR_PHASE=#{phase}/#{family}"
  exit 1
end
