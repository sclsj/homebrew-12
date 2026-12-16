# Read actual legacy selector predicates. This does not install anything.
require "digest"
require "json"
require "formulary"
require "formula_installer"

abort unless ARGV.length == 6
prefix,cellar,expected,recipe,archive,recipe_sha = ARGV
abort unless %w[yes no].include?(expected) && [archive,recipe_sha].all? { |v| v.match?(/\A[a-f0-9]{64}\z/) }
abort unless HOMEBREW_PREFIX.to_s == prefix && HOMEBREW_CELLAR.to_s == cellar
%w[HOMEBREW_RELOCATE_BUILD_PREFIX HOMEBREW_FORCE_BOTTLE HOMEBREW_BOTTLE_DOMAIN HOMEBREW_ARTIFACT_DOMAIN].each do |key|
  abort if ENV.key?(key)
end
abort unless Digest::SHA256.file(recipe).hexdigest == recipe_sha && Utils::Bottles.tag.to_sym == :arm64_monterey
formula = Formulary.factory(recipe, force_bottle: false)
abort unless formula.name == "lout" && formula.pkg_version.to_s == "3.43.5" && !formula.local_bottle_path
bottle = formula.bottle_for_tag(Utils::Bottles.tag)
url = "http://127.0.0.1:8765/lout-3.43.5.arm64_monterey.bottle.tar.gz"
abort unless bottle&.cellar == "/opt/homebrew/Cellar" && bottle.resource.checksum.to_s == archive && bottle.url.to_s == url
want=expected=="yes"
compatible=bottle.compatible_locations?
will_pour=FormulaInstaller.new(formula, force_bottle: false).pour_bottle?
abort unless compatible==want && will_pour==want
puts JSON.generate("formula"=>formula.name, "version"=>formula.pkg_version.to_s, "prefix"=>prefix,
                   "cellar"=>cellar, "sha256"=>archive, "url"=>url, "reported-cellar"=>bottle.cellar.to_s,
                   "compatible"=>compatible, "eligible"=>will_pour)
