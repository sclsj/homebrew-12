#!/usr/bin/env ruby
require_relative "../scripts/verify-gpatch-inline-test"

base = File.binread(ARGV.fetch(0))
proof = ExactGpatchInlineTest.verify!(base)
raise "wrong exact fixture SHA" unless proof[:test_fixture_sha256] ==
  "c6abbd85463ea6b5ab6f608000ce4bb167a99da6a36968454dd3e8609e30679d"

mutations = {
  "more Ruby patch DSL outside test" => base.sub("  deny_network_access!", "  patch :DATA\n  deny_network_access!"),
  "patch DSL with receiver" => base.sub("  deny_network_access!", "  self.patch :DATA\n  deny_network_access!"),
  "resource DSL outside test" => base.sub("  deny_network_access!", "  resource \"example\" do\n  end\n  deny_network_access!"),
  "resource DSL inside test" => base.sub("    assert_equal", "    resource \"example\" do\n    end\n    assert_equal"),
  "interpolated heredoc" => base.sub("      > hello", '      > #{99}'),
  "changed literal and assertion" => base.gsub("hello", "hi"),
  "otherwise valid assignment outside test" => base.sub("  test do", "  def test"),
  "argument has different role" => base.sub('", patch)', '", self.patch)'),
  "executed extra command" => base.sub("    if OS.mac?", "    system \"printf never-run\"\n    if OS.mac?"),
  "embedded data tail" => base + "__END__\nother patch\n",
  "malformed Ruby" => base.sub("    EOS", "    wrong_closing_delimiter"),
}

mutations.each do |label, changed|
  raise "fixture did not change: #{label}" if changed == base
  begin
    ExactGpatchInlineTest.validate_syntax!(changed)
  rescue ArgumentError
    begin
      ExactGpatchInlineTest.verify!(changed)
    rescue ArgumentError
      next
    end
    raise "changed hash was accepted: #{label}"
  end
  raise "changed Ruby syntax was accepted: #{label}"
end
puts "Exact positive and #{mutations.size} independent syntax and immutable recipe negative cases passed."
