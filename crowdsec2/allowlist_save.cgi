#!/usr/bin/perl
# allowlist_save.cgi
# Create or delete an allowlist, or add and remove values

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'allow_err'});
&require_edit();

my $return = $in{'return'} && $in{'return'} =~ /^[\w.\-]+\.cgi(\?[^\s<>"]*)?$/ ?
	$in{'return'} : 'allowlists.cgi';
my $action = $in{'action'} || '';
my $name = $in{'name'} // '';
&valid_allowlist_name($name) || &error($text{'allow_ename'});
my %exists = map { $_->{'name'} => 1 } @{&get_allowlists()};

if ($action eq 'create') {
	my $desc = $in{'description'} // '';
	$desc =~ s/[^\w .:,\/\-]//g;
	my ($rc, $out) = &cscli_run('allowlists', 'create', $name,
				    '-d', $desc eq '' ? $name : $desc);
	$rc && &error(&html_escape($out));
	&webmin_log('create', 'allowlist', $name);
	}
elsif ($action eq 'delete') {
	$exists{$name} || &error($text{'allow_egone'});
	my ($rc, $out) = &cscli_run('allowlists', 'delete', $name);
	$rc && &error(&html_escape($out));
	&webmin_log('delete', 'allowlist', $name);
	}
elsif ($action eq 'add') {
	my @vals = grep { length } map { s/^\s+|\s+$//gr }
		   split(/[\s,;]+/, $in{'value'} // '');
	@vals || &error($text{'dec_enone'});
	foreach my $v (@vals) {
		&valid_ip($v) || &error(&text('dec_ebad', &html_escape($v)));
		}
	my $exp = $in{'expiration'} // '';
	$exp eq '' || &valid_duration($exp) || &error($text{'dec_eduration'});
	my $comment = $in{'comment'} // '';
	$comment =~ s/[^\w .:,\/\-]//g;
	if (!$exists{$name}) {
		# Adding to a new list creates it first
		my ($rc, $out) = &cscli_run('allowlists', 'create', $name, '-d',
					    'Created from Webmin');
		$rc && &error(&html_escape($out));
		}
	my ($rc, $out) = &cscli_run('allowlists', 'add', $name, @vals,
		$exp ne '' ? ( '-e', $exp ) : ( ),
		$comment ne '' ? ( '-d', $comment ) : ( ));
	$rc && &error(&html_escape($out));
	# Allowing an address also lifts its current bans, if asked
	if ($in{'unban'}) {
		foreach my $v (@vals) {
			&cscli_run('decisions', 'delete',
				   &valid_ip($v) eq 'range' ? '--range' : '--ip', $v);
			}
		}
	&webmin_log('add', 'allowlist', $name, { 'values' => join(' ', @vals) });
	}
elsif ($action eq 'remove') {
	my $v = $in{'value'} // '';
	&valid_ip($v) || &error(&text('dec_ebad', &html_escape($v)));
	my ($rc, $out) = &cscli_run('allowlists', 'remove', $name, $v);
	$rc && &error(&html_escape($out));
	&webmin_log('remove', 'allowlist', $name, { 'values' => $v });
	}
else {
	&error($text{'dec_eaction'});
	}
&redirect($return);
