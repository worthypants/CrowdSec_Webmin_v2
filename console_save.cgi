#!/usr/bin/perl
# console_save.cgi
# Change the console sharing options, or enroll with a key

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'con_err'});
&require_edit();

my $action = $in{'action'} || '';
if ($action eq 'share') {
	my $cur = &get_console_status()->{'sharing_options'} || { };
	my (@on, @off);
	foreach my $o ('manual', 'custom', 'tainted', 'context') {
		my $want = $in{'share_'.$o} ? 1 : 0;
		next if ($want == ($cur->{$o} ? 1 : 0));
		push(@{$want ? \@on : \@off}, $o);
		}
	my $out = '';
	if (@on) {
		my ($rc, $o) = &cscli_run('console', 'enable', @on);
		$rc && &error(&html_escape($o));
		$out .= $o;
		}
	if (@off) {
		my ($rc, $o) = &cscli_run('console', 'disable', @off);
		$rc && &error(&html_escape($o));
		$out .= $o;
		}
	&webmin_log('share', 'console', undef, { 'on' => "@on", 'off' => "@off" });
	&redirect('console.cgi');
	}
elsif ($action eq 'enroll') {
	my $key = $in{'key'} // '';
	$key =~ s/\s+//g;
	$key =~ /^[\w\-]{8,128}$/ || &error($text{'con_ekey'});
	my @args = ( 'console', 'enroll' );
	if (!$in{'ename_def'}) {
		$in{'ename'} =~ /^[\w.\-]{1,64}$/ || &error($text{'con_ename'});
		push(@args, '--name', $in{'ename'});
		}
	foreach my $t (grep { length } split(/[\s,]+/, $in{'tags'} // '')) {
		$t =~ /^[\w.\-]{1,32}$/ || &error($text{'con_etag'});
		push(@args, '--tags', $t);
		}
	push(@args, '--overwrite') if ($in{'overwrite'});
	push(@args, $key);
	my ($rc, $out) = &cscli_run(@args);
	&webmin_log('enroll', 'console');
	&result_page('console', $text{'con_enroll'}, !$rc, $out,
		     'console.cgi', $text{'con_return'});
	}
else {
	&error($text{'dec_eaction'});
	}
