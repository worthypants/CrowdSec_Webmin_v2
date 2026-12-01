#!/usr/bin/perl
# decision_save.cgi
# Add, delete or import decisions

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'dec_err'});
&require_edit();

my $return = $in{'return'} && $in{'return'} =~ /^[\w.\-]+\.cgi(\?[^\s<>"]*)?$/ ?
	$in{'return'} : 'decisions.cgi';
my $action = $in{'action'} || '';

if ($action eq 'add') {
	my $v = $in{'value'} // '';
	$v =~ s/^\s+|\s+$//g;
	my $kind = &valid_ip($v) || &error($text{'dec_evalue'});
	my ($type, $dur, $reason) = &decision_opts();
	my ($rc, $out) = &cscli_run('decisions', 'add',
		$kind eq 'range' ? '--range' : '--ip', $v,
		'--type', $type, '--duration', $dur, '--reason', $reason);
	$rc && &error(&html_escape($out));
	&webmin_log('add', 'decision', $v, { 'type' => $type, 'duration' => $dur });
	}
elsif ($action eq 'delete') {
	my @out;
	if ($in{'id'}) {
		$in{'id'} =~ /^\d+$/ || &error($text{'dec_eid'});
		my ($rc, $out) = &cscli_run('decisions', 'delete', '--id', $in{'id'});
		$rc && &error(&html_escape($out));
		&webmin_log('delete', 'decision', $in{'id'});
		}
	else {
		my @vals = grep { length } split(/\0/, $in{'d'} // '');
		@vals || &error($text{'dec_enone'});
		foreach my $v (@vals) {
			my $kind = &valid_ip($v) || &error($text{'dec_evalue'});
			my ($rc, $out) = &cscli_run('decisions', 'delete',
				$kind eq 'range' ? '--range' : '--ip', $v);
			$rc && &error(&html_escape($out));
			}
		&webmin_log('delete', 'decisions', scalar(@vals), { 'values' => join(' ', @vals) });
		}
	}
elsif ($action eq 'import') {
	my @vals = grep { length } map { s/^\s+|\s+$//gr }
		   split(/[\r\n,;]+/, $in{'values'} // '');
	@vals || &error($text{'dec_enone'});
	foreach my $v (@vals) {
		&valid_ip($v) || &error(&text('dec_ebad', &html_escape($v)));
		}
	my ($type, $dur, $reason) = &decision_opts();
	# Addresses and ranges are imported separately, as the scope is given
	# once per import
	my %by = ( 'ip' => [ grep { &valid_ip($_) eq 'ip' } @vals ],
		   'range' => [ grep { &valid_ip($_) eq 'range' } @vals ] );
	my $out = '';
	foreach my $scope ('ip', 'range') {
		next if (!@{$by{$scope}});
		my $tmp = &transname();
		&write_file_contents($tmp, join("\n", @{$by{$scope}})."\n");
		my ($rc, $o) = &cscli_run('decisions', 'import', '-i', $tmp,
			'--format', 'values', '--scope', $scope, '--type', $type,
			'--duration', $dur, '--reason', $reason);
		unlink($tmp);
		$rc && &error(&html_escape($o));
		$out .= $o;
		}
	&webmin_log('import', 'decisions', scalar(@vals));
	&result_page('decisions', $text{'dec_import'}, 1, $out,
		     'decisions.cgi', $text{'dec_return'});
	exit;
	}
else {
	&error($text{'dec_eaction'});
	}
&redirect($return);

# decision_opts()
# Returns the validated type, duration and reason inputs
sub decision_opts
{
my $type = $in{'type'} || 'ban';
$type =~ /^(ban|captcha|throttle)$/ || &error($text{'dec_etype'});
my $dur = $in{'duration'} || '4h';
&valid_duration($dur) || &error($text{'dec_eduration'});
my $reason = $in{'reason'} // '';
$reason =~ s/[^\w .:\/\-]//g;
$reason = 'webmin' if ($reason eq '');
return ($type, $dur, substr($reason, 0, 128));
}
