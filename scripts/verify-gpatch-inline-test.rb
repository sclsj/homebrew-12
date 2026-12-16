#!/usr/bin/env ruby
# Source-only syntax proof. Never require/load/eval the formula.
require "digest"
require "json"
require "ripper"

module ExactGpatchInlineTest
  RECIPE_SHA = "ae95c56efa9f1a5009397c9da4bdd641e8f417602fedeff8317ccf6aac4f466f"
  TEST = <<~'REFERENCE'
    test do
      testfile = testpath/"test"
      testfile.write "homebrew\n"
      patch = <<~EOS
        1c1
        < homebrew
        ---
        > hello
      EOS
      if OS.mac?
        pipe_output("#{bin}/gpatch #{testfile}", patch)
      else
        pipe_output("#{bin}/patch #{testfile}", patch)
      end
      assert_equal "hello", testfile.read.chomp
    end
  REFERENCE
  PATCH = "1c1\n< homebrew\n---\n> hello\n".freeze
  USES = [[51, 4], [58, 47], [60, 46]].freeze

  def self.check!(condition, message)
    raise ArgumentError, message unless condition
  end

  def self.without_locations(ast)
    return ast unless ast.is_a?(Array)

    if ast[0].is_a?(Symbol) && ast[0].to_s.start_with?("@")
      return ast[0, 2]
    end

    ast.map { |item| without_locations(item) }
  end

  def self.direct_test?(node)
    return false unless node.is_a?(Array) && node[0] == :method_add_block

    invocation = node[1]
    invocation = invocation[1] if invocation[0] == :method_add_arg && invocation[2] == []
    invocation[0] == :fcall && invocation[1][0, 2] == [:@ident, "test"]
  end

  # Separate from the immutable recipe pin so regression fixtures can test
  # syntax refusal without emitting successful production proof for new bytes.
  def self.validate_syntax!(recipe)
    ast = Ripper.sexp(recipe)
    check!(ast && ast[0] == :program && ast[1].size == 1, "Expected one Ruby formula class")
    klass = ast[1].first
    check!(klass[0] == :class && klass[1][0] == :const_ref && klass[1][1][0, 2] == [:@const, "Gpatch"] &&
           klass[2][0] == :var_ref && klass[2][1][0, 2] == [:@const, "Formula"] &&
           klass[3][0] == :bodystmt, "Unexpected formula class or scope")
    tests = klass[3][1].select { |entry| direct_test?(entry) }
    check!(tests.size == 1 && without_locations(tests.first) == without_locations(Ripper.sexp(TEST)[1].first),
           "The unique direct test block, patch literal or test assertions differ")
    nodes = tests.first[2][2][1]
    patch_node = nodes.fetch(2)
    content = patch_node.fetch(2).fetch(1).drop(1)
    check!(patch_node[0] == :assign && patch_node[1] == [:var_field, [:@ident, "patch", USES[0]]] &&
           patch_node[2][0] == :string_literal && content.all? { |part| part[0] == :@tstring_content } &&
           content.map { |part| part[1] }.join == PATCH, "Patch is not the exact noninterpolated local test fixture")
    lex = Ripper.lex(recipe)
    want = USES.map { |loc| [loc, "patch"] }
    # Ripper lex distinguishes identifiers from words in comments, strings
    # and the test heredoc. No resource/patch identifier is accepted except
    # one local assignment and two exact reads in the complete test AST.
    got = lex.select do |at, token, word, state|
      [:on_ident, :on_const, :on_ivar, :on_cvar, :on_gvar].include?(token) &&
        %w[patch resource @patch @resource @@patch @@resource $patch $resource].include?(word)
    end.map { |at, token, word, state| [at, word] }
    check!(got == want, "Unexpected resource/patch DSL identifier or local variable scope")
    check!(lex.none? { |token| token[1] == :on___end__ }, "Unexpected Ruby embedded DATA/patch bytes")
    true
  end

  def self.verify!(recipe)
    actual = Digest::SHA256.hexdigest(recipe)
    check!(actual == RECIPE_SHA, "Original gpatch recipe SHA changed")
    validate_syntax!(recipe)
    {
      schema: 1,
      status: "exact-gpatch-inline-test-fixture-not-source-patch",
      original_recipe_sha256: actual,
      test_fixture_sha256: Digest::SHA256.hexdigest(PATCH),
      local_patch_identifier_locations: USES,
      additional_patch_or_resource_dsl_calls: false,
    }
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    raise ArgumentError, "Use exact pinned recipe from stdin" unless ARGV.empty?
    contents = STDIN.read(2_000_001)
    raise ArgumentError, "Invalid recipe size" unless contents.bytesize.between?(1, 2_000_000)
    puts JSON.generate(ExactGpatchInlineTest.verify!(contents))
  rescue ArgumentError => e
    warn "gpatch inline-test source proof refused: #{e.message}"
    exit 1
  end
end
