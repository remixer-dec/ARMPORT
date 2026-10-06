#!/usr/bin/env perl
# Explicit generated-copy cleanup on minimal builders without Python.
use strict;
use warnings;
use Cwd qw(abs_path);
use File::Find;
use File::Path qw(remove_tree);
use Getopt::Long qw(GetOptions);
use JSON::PP;

my (@roots,@targets,@protected,$apply,$receipt);
GetOptions('allow-root=s@'=>\@roots,'target=s@'=>\@targets,
           'protect=s@'=>\@protected,'apply'=>\$apply,'receipt=s'=>\$receipt) or die "invalid arguments\n";
@roots && @targets or die "explicit roots and targets required\n";
sub under { my ($a,$b)=@_; return $a eq $b || index($a,"$b/")==0; }
sub resolved { my ($p)=@_; return abs_path($p) // die "artifact is absent\n"; }
sub signature { my @s=stat($_[0]); @s or die "artifact disappeared\n"; return join(':',@s[0,1,7,9]); }
@roots=map { resolved($_) } @roots;
@protected=map { resolved($_) } @protected;
my @validated;
for my $p (@targets) {
    $p=~m{^/} && !-l $p && resolved($p) eq $p or die "noncanonical target\n";
    (grep { under($p,$_) && $p ne $_ } @roots) or die "target outside allowed strict children\n";
    !(grep { under($p,$_) || under($_,$p) } @protected) or die "protected artifact overlap\n";
    !(grep { under($p,$_) || under($_,$p) } @validated) or die "overlapping targets\n";
    push @validated,$p;
}
if ($receipt) {
    !-e $receipt && !(grep { under($receipt,$_) } @validated) or die "receipt path is unsafe\n";
}
my %kept=map { $_=>signature($_) } @protected;
my %original=map { $_=>signature($_) } @validated;
sub unused {
    for my $proc (glob('/proc/[0-9]*')) {
        for my $link ("$proc/cwd","$proc/exe",glob("$proc/fd/*")) {
            my $value=readlink($link); next unless defined($value);
            $value=~s/ \(deleted\)$//;
            !(grep { under($value,$_) } @validated) or die "target held by a live process\n";
        }
        if (open my $maps,'<',"$proc/maps") {
            while (my $line=<$maps>) {
                my @fields=split /\s+/,$line,6; next unless @fields==6;
                my $value=$fields[5]; chomp $value; $value=~s/ \(deleted\)$//;
                !(grep { under($value,$_) } @validated) or die "target mapped by a live process\n";
            }
            close $maps;
        }
    }
}
unused();
my (%seen,$allocated,$files);
($allocated,$files)=(0,0);
find({no_chdir=>1,wanted=>sub {
    my @s=lstat($File::Find::name); return if -d _; $files++;
    my $key="$s[0]:$s[1]"; $allocated+=$s[12]*512 unless $seen{$key}++;
}},@validated);
my @deleted;
if ($apply) {
    unused();
    for my $p (@validated) {
        !-l $p && signature($p) eq $original{$p} or die "target changed\n";
        my $errors;
        remove_tree($p,{safe=>1,error=>\$errors});
        !@$errors && !-e $p or die "deletion failed\n";
        push @deleted,$p;
    }
    for my $p (@protected) { signature($p) eq $kept{$p} or die "protected artifact changed\n"; }
}
my $status=$apply ? 'DELETED' : 'PREVIEW';
if ($receipt) {
    open my $out,'>',$receipt or die "cannot create receipt\n";
    print $out JSON::PP->new->canonical->pretty->encode({status=>$status,targets=>\@validated,
        protected=>\@protected,deleted=>\@deleted,allocated_bytes=>$allocated,files=>$files});
    close $out or die "cannot complete receipt\n";
}
printf "sr-cleanup=%s targets=%d deleted=%d allocated_GiB=%.3f files=%d protected=%d\n",
       $status,scalar(@validated),scalar(@deleted),$allocated/1024**3,$files,scalar(@protected);
