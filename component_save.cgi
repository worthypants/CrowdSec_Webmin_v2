#!/usr/bin/perl
# component_save.cgi
# Add or delete a remediation component, or delete a log processor

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'comp_err'});
&require_edit();

my $action = $in{'action'} || '';
my $name = $in{'name'} // '';
$name =~ /^[\w.\-@]{1,128}$/ || &error($text{'comp_ename'});
if ($action eq 'add_bouncer') {
	my ($rc, $out) = &cscli_run('bouncers', 'add', $name, '-o', 'raw');
	$rc && &error(&html_escape($out));
	&webmin_log('add', 'bouncer', $name);
	(my $key = $out) =~ s/\s+//g;
	&page_header('index');
	print &ui_card({
		'title' => &text('comp_added', $name),
		'state' => 'success',
		'body' => &ui_alert_box($text{'comp_key_once'}, 'warn').
			  &ui_dl([ [ $text{'comp_key'}, &ui_code($key) ],
				   [ $text{'comp_lapi'}, &ui_code(&lapi_url()) ] ]).
			  &ui_note($text{'comp_key_note'}),
		});
	&page_footer('index.cgi', $text{'index_return'});
	exit;
	}
elsif ($action eq 'delete_bouncer') {
	my ($rc, $out) = &cscli_run('bouncers', 'delete', $name);
	$rc && &error(&html_escape($out));
	&webmin_log('delete', 'bouncer', $name);
	}
elsif ($action eq 'delete_machine') {
	my ($rc, $out) = &cscli_run('machines', 'delete', $name);
	$rc && &error(&html_escape($out));
	&webmin_log('delete', 'machine', $name);
	}
else {
	&error($text{'dec_eaction'});
	}
&redirect('index.cgi');
