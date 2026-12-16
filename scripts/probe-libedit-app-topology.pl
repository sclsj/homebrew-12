#!/usr/bin/perl
use strict;
use warnings;
use Cwd qw(realpath);
use Digest::SHA qw(sha256_hex);
use Errno qw(ENOENT);
use Fcntl qw(:DEFAULT :mode);
use JSON::PP ();
use POSIX qw(uname);

my $branch = 'refs/heads/dot/monterey-libedit-app-topology';
my $xcode = '/Applications/Xcode_16.4.app';
my $froot = "$xcode/Contents/Developer/Library/Frameworks/Python3.framework";
my $root = "$froot/Versions/3.9";
my $clang = "$xcode/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang";
my $sdk = "$xcode/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX15.5.sdk";
my %pin = (
    python => '5c5950c62eee5fd227a67e4bdfcde81c9add59799bba0949635f3d5ba9661c26',
    framework => '8bc2b550b2a7da2e4efa23e34a3939fc1ed835ce356281749d3fb0f7ba506e30',
    clang => '4c458256bcdf913774de1bb4a37768244d3b41f32ad55afb2dfec3432f46f4fe',
    sdk => '58a133735f0a55a624a1703067059f6e78925e51725ec6e1f966072e142c9c42',
);
my $max_plist = 128 * 1024;
my @dirs = (['resources','Resources'],['app','Python.app'],['contents','Contents'],['macos','MacOS']);
my %approved_failure = map { $_ => 1 }
    qw(host-not-exact static-tools-unavailable toolchain-not-exact framework-root-not-exact);

sub refuse { die "$_[0]\n" }
sub same_stamp {
    my ($a,$b) = @_;
    return 0 unless @$a && @$b;
    # dev, inode, mode, nlink, owner/group, size, mtime, ctime. No atime.
    for my $i (0,1,2,3,4,5,7,9,10) { return 0 unless $a->[$i] == $b->[$i] }
    return 1;
}
sub kind {
    my ($path) = @_;
    my @s = lstat($path);
    return (0+$! == ENOENT ? 'missing' : 'unavailable',[]) unless @s;
    my $m=$s[2];
    return (S_ISLNK($m) ? 'symlink' : S_ISDIR($m) ? 'directory' :
            S_ISREG($m) ? 'regular' : 'other', \@s);
}
sub stable_kind {
    my ($p)=@_;
    my ($ka,$a)=kind($p);
    my ($kb,$b)=kind($p);
    return ('unavailable',[]) unless $ka eq $kb && ((!@$a && !@$b) || same_stamp($a,$b));
    return ($ka,$a);
}
sub exact {
    my ($p)=@_;
    my $r=realpath($p);
    return defined $r && $r eq $p;
}
sub open_snapshot {
    my ($p,$snap)=@_;
    return unless exact($p);
    return unless sysopen(my $fh,$p,O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    return unless same_stamp($snap,[stat($fh)]) && same_stamp($snap,[lstat($p)]) && exact($p);
    return $fh;
}
sub still {
    my ($list)=@_;
    for my $entry (@$list) {
        my ($p,$snap,$fd)=@$entry;
        return 0 unless same_stamp($snap,[lstat($p)]) && same_stamp($snap,[stat($fd)]) && exact($p);
    }
    return 1;
}
sub command {
    my ($input,$max,@args)=@_;
    my ($in_reader,$in_writer);
    return if defined $input && !pipe($in_reader,$in_writer);
    my $pid=open(my $reader,'-|');
    return unless defined $pid;
    if ($pid == 0) {
        my %sterile=(PATH=>'/usr/bin:/bin:/usr/sbin:/sbin', LANG=>'C', LC_ALL=>'C');
        %ENV=%sterile;
        open(STDERR,'>','/dev/null') or POSIX::_exit(125);
        if (defined $input) {
            close($in_writer);
            open(STDIN,'<&',$in_reader) or POSIX::_exit(125);
            close($in_reader);
        } else { open(STDIN,'<','/dev/null') or POSIX::_exit(125) }
        exec {$args[0]} @args or POSIX::_exit(125);
    }
    if (defined $input) {
        close($in_reader);
        local $SIG{PIPE}='IGNORE';
        my $sent=print {$in_writer} $input;
        my $closed=close($in_writer);
        if (!$sent || !$closed) { kill 'TERM',$pid; close($reader); return }
    }
    my $raw='';
    while (1) {
        my $n=sysread($reader,my $chunk,4096);
        if (!defined $n || length($raw)+$n>$max) {
            kill 'TERM',$pid;
            close($reader);
            return;
        }
        last unless $n;
        $raw.=$chunk;
    }
    return close($reader) ? $raw : undef;
}
sub plist_string {
    my ($p,$snap,$key,$bound,$anc)=@_;
    return unless $snap->[7]>0 && $snap->[7]<=$max_plist && still($anc);
    my $fd=open_snapshot($p,$snap);
    return unless $fd;
    my $raw='';
    while (1) {
        my $n=sysread($fd,my $buf,4096);
        return unless defined $n && length($raw)+$n<=$max_plist;
        last unless $n;
        $raw.=$buf;
    }
    return unless length($raw)==$snap->[7] && still([@$anc,[$p,$snap,$fd]]);
    my $output=command($raw,$bound,'/usr/bin/plutil','-extract',$key,'raw','-expect','string','-n','-o','-','-');
    return unless still([@$anc,[$p,$snap,$fd]]) && defined $output;
    return $output;
}
sub signed {
    return defined command(undef,4096,'/usr/bin/codesign','--verify','--strict','-R','=anchor apple',$_[0]);
}
sub plist_label {
    return 'unknown-or-unavailable' unless defined $_[0];
    return $_[0] eq 'Python' || $_[0] eq 'Python3' ? $_[0] : 'other-value';
}
sub candidate {
    my ($parent,$name,$anc)=@_;
    return 'unavailable' unless still($anc);
    my $p="$parent/$name";
    my ($type,$st)=stable_kind($p);
    return still($anc) ? $type : 'unavailable' unless $type eq 'regular';
    my $fd=open_snapshot($p,$st);
    return 'regular-changed' unless $fd;
    my $proven=signed($p);
    return 'regular-changed' unless still([@$anc,[$p,$st,$fd]]);
    my $mode=$st->[2] & 0111 ? 'exec' : 'noexec';
    return $proven ? "regular-apple-$mode" : "regular-apple-not-proven-$mode";
}
sub checked_file {
    my ($path,$bound,$digest,$want_signature)=@_;
    my ($k,$st)=kind($path);
    refuse('toolchain-not-exact') unless $k eq 'regular' && $st->[7]>0 && $st->[7]<=$bound;
    my $fd=open_snapshot($path,$st);
    refuse('toolchain-not-exact') unless $fd;
    my $d=Digest::SHA->new(256);
    my $size=0;
    while (1) {
        my $n=sysread($fd,my $chunk,1024**2);
        refuse('toolchain-not-exact') unless defined $n && ($size+=$n)<=$bound;
        last unless $n;
        $d->add($chunk);
    }
    refuse('toolchain-not-exact') unless $size==$st->[7] && $d->hexdigest eq $digest &&
        (!$want_signature || signed($path)) && still([[$path,$st,$fd]]);
    return [$path,$st,$fd];
}
sub host {
    my @unix=uname();
    refuse('host-not-exact') unless ($ENV{GITHUB_ACTIONS}||'') eq 'true' &&
        ($ENV{RUNNER_ENVIRONMENT}||'') eq 'github-hosted' &&
        ($ENV{GITHUB_REPOSITORY}||'') eq 'sclsj/homebrew-12' &&
        ($ENV{GITHUB_REF}||'') eq $branch && ($ENV{GITHUB_SHA}||'') =~ /\A[a-f0-9]{40}\z/ &&
        ($unix[0]||'') eq 'Darwin' && ($unix[4]||'') eq 'arm64';
    for my $p ('/usr/bin/perl','/usr/bin/plutil','/usr/bin/codesign') {
        refuse('static-tools-unavailable') unless -f $p && -x _ && exact($p);
    }
    my $keys='';
    while (1) {
        my $n=sysread(STDIN,my $buf,4096);
        refuse('host-not-exact') unless defined $n && length($keys)+$n<=65536;
        last unless $n;
        $keys.=$buf;
    }
    my @keys=split(/\n/,$keys);
    refuse('host-not-exact') unless @keys;
    for my $p (@keys,keys %ENV) {
        refuse('host-not-exact') unless $p =~ /\A[A-Za-z_][A-Za-z0-9_]{0,127}\z/ &&
            $p !~ /\A(?:DYLD_|PYTHON)/ && $p !~ /\A(?:DEVELOPER_DIR|SDKROOT)\z/;
    }
    my $system='/System/Library/CoreServices/SystemVersion.plist';
    my ($k,$st)=kind($system);
    my $version=$k eq 'regular' ? plist_string($system,$st,'ProductVersion',128,[]) : undef;
    refuse('host-not-exact') unless defined $version && $version =~ /\A15\.[0-9]+(?:\.[0-9]+)?\z/;
}
sub inspect_topology {
    my ($anc)=@_;
    my %r=(status=>'static-topology-observed',
        map { $_ => 'uninspected' } qw(resources app contents macos plist python python3));
    my $path=$root;
    for my $item (@dirs) {
        my ($field,$name)=@$item;
        $path.="/$name";
        refuse('framework-root-not-exact') unless still($anc);
        my ($k,$st)=stable_kind($path);
        $r{$field}=$k;
        last unless $k eq 'directory';
        my $fd=open_snapshot($path,$st);
        if (!$fd || !still($anc)) { $r{$field}='unavailable'; last }
        push @$anc,[$path,$st,$fd];
        if ($field eq 'contents') {
            my $p="$path/Info.plist";
            my ($type,$info)=stable_kind($p);
            $r{plist}=$type eq 'regular' ? plist_label(plist_string($p,$info,'CFBundleExecutable',256,$anc)) : $type;
        }
        if ($field eq 'macos') {
            $r{python}=candidate($path,'Python',$anc);
            $r{python3}=candidate($path,'Python3',$anc);
        }
    }
    refuse('framework-root-not-exact') unless still($anc);
    return \%r;
}
sub run {
    host();
    my ($xk,$xs)=kind($xcode);
    my $xf=$xk eq 'directory' ? open_snapshot($xcode,$xs) : undef;
    refuse('toolchain-not-exact') unless $xf;
    my @anc=([$xcode,$xs,$xf]);
    my $ver="$xcode/Contents/version.plist";
    my ($vk,$vs)=kind($ver);
    my $build=$vk eq 'regular' ? plist_string($ver,$vs,'ProductBuildVersion',128,\@anc) : undef;
    refuse('toolchain-not-exact') unless defined $build && $build eq '16F6';
    my $bin=realpath("$root/bin/python3") || '';
    my $real_clang=realpath($clang) || '';
    my $sdkroot=realpath($sdk) || '';
    my $settings=realpath("$sdk/SDKSettings.json") || '';
    refuse('toolchain-not-exact') unless ( $bin eq "$root/bin/python3" || $bin eq "$root/bin/python3.9" )
        && index($real_clang,"$xcode/")==0
        && index($sdkroot,"$xcode/")==0 && index($settings,"$sdkroot/")==0 &&
        (realpath("$froot/Versions/Current") || '') eq $root;
    my @pinned=(
        checked_file($bin,256*1024**2,$pin{python},1),
        checked_file("$root/Python3",256*1024**2,$pin{framework},1),
        checked_file($real_clang,256*1024**2,$pin{clang},1),
        checked_file($settings,2*1024**2,$pin{sdk},0),
    );
    my ($k,$st)=kind($root);
    my $fd=$k eq 'directory' ? open_snapshot($root,$st) : undef;
    refuse('framework-root-not-exact') unless $fd;
    push @anc,[$root,$st,$fd];
    my $r=inspect_topology(\@anc);
    refuse('toolchain-not-exact') unless still(\@pinned) &&
        (realpath("$root/bin/python3") || '') eq $bin && (realpath($clang) || '') eq $real_clang &&
        (realpath("$sdk/SDKSettings.json") || '') eq $settings &&
        (realpath("$froot/Versions/Current") || '') eq $root;
    return $r;
}
sub main {
    my $r=eval { run() };
    if (!$r) {
        my $why=$@;
        chomp $why;
        $r={status=>$approved_failure{$why} ? $why : 'framework-root-not-exact'};
    }
    print JSON::PP->new->canonical->encode($r),"\n";
    return $r->{status} eq 'static-topology-observed' ? 0 : 1;
}
exit(main()) unless caller;
1;
