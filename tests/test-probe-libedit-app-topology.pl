#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
my $probe=$ENV{PROBE_FIXTURE_PATH} || './scripts/probe-libedit-app-topology.pl';
my $loaded=do $probe;
die "probe fixture could not load\n" unless $loaded;
is(plist_label("Python"),"Python","default name");
is(plist_label("Python3"),"Python3","configured name");
is(plist_label("scratch/sensitive"),"other-value","does not reflect unknown values");
is(plist_label(undef),"unknown-or-unavailable","parser refusal is not absence");

my $a=[1,2,0100755,1,0,0,0,512,9,10,11];
my $b=[@$a]; $b->[1]++;
ok(same_stamp($a,$a),"same file metadata");
ok(!same_stamp($a,$b),"inode drift");
{
    no warnings 'redefine';
    local *main::still=sub { 1 };
    local *main::kind=sub { ("symlink",$a) };
    local *main::open_snapshot=sub { die "must not open symlink\n" };
    local *main::signed=sub { die "must not sign symlink\n" };
    is(candidate('/known','Python',[]),'symlink',"never follows a symlink");
}
{
    no warnings 'redefine';
    local *main::kind=sub { ("regular",$a) };
    local *main::open_snapshot=sub { bless {}, 'FakeHandle' };
    local *main::signed=sub { 1 };
    local *main::still=sub { 1 };
    is(candidate('/known','Python',[]),'regular-apple-exec',"present exact signed regular executable");
    local *main::signed=sub { 0 };
    is(candidate('/known','Python3',[]),'regular-apple-not-proven-exec',"signature failure is unproved");
    local *main::still=sub { @{$_[0]}==0 };
    is(candidate('/known','Python3',[]),'regular-changed',"path/descriptor drift rejects signature");
}
my $bytes="pinned input\0\n";
is(command($bytes,30,'/usr/bin/perl','-e','print while <STDIN>'),$bytes,"child receives bounded exact plist bytes");
ok(!defined command(undef,3,'/usr/bin/perl','-e','print q(opaque-private-output)'),"oversize child output fails");
done_testing();
