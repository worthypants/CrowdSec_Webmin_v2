#!/usr/bin/perl
# hub_save.cgi
# Install, upgrade or remove hub items, update the index or upgrade all

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'hub_err'});
&require_edit();

my $return = $in{'return'} && $in{'return'} =~ /^hub(_item)?\.cgi(\?[^\s<>"]*)?$/ ?
	$in{'return'} : 'hub.cgi';
# The action comes from the clicked button : a named submit, or the
# action field of a single-item form
my $action = $in{'install'} ? 'install' : $in{'upgrade'} ? 'upgrade' :
	     $in{'remove'} ? 'remove' : $in{'action'} || '';
my @args;
my $title;
if ($action eq 'update') {
	@args = ( 'hub', 'update' );
	$title = $text{'hub_update'};
	}
elsif ($action eq 'upgrade_all') {
	@args = ( 'hub', 'upgrade' );
	$title = $text{'hub_upgrade_all'};
	}
elsif ($action =~ /^(install|upgrade|remove)$/) {
	my $type = $in{'type'};
	&valid_hub_type($type) || &error($text{'hub_etype'});
	my @names = grep { length } split(/\0/, $in{'name'} // '');
	@names || &error($text{'hub_enone'});
	foreach my $n (@names) {
		&valid_hub_name($n) || &error($text{'hub_ename'});
		}
	@args = ( $type, $action, @names );
	$title = &text('hub_did_'.$action, scalar(@names));
	}
else {
	&error($text{'dec_eaction'});
	}

my ($rc, $out) = &cscli_run(@args);
&webmin_log($action, 'hub', join(' ', @args[2 .. $#args]) || $action);
my $reload = !$rc && $action ne 'update' && &can_edit('services') ?
	&ui_form_start('service.cgi', 'post').&ui_hidden('service', 'crowdsec').
	&ui_hidden('action', 'reload').&ui_hidden('return', $return).
	&ui_action_button($text{'hub_reload_now'}, 'primary',
			  { 'type' => 'submit', 'icon' => 'refresh' }).
	&ui_form_end() : '';
&page_header('hub');
print &ui_card({
	'title' => $title,
	'state' => $rc ? 'danger' : 'success',
	'body' => &ui_alert_box($rc ? $text{'result_failed'} :
		$action eq 'update' ? $text{'result_ok'} : $text{'hub_reload_needed'},
		$rc ? 'danger' : 'success').
		&ui_tag('pre', &html_escape($out), { 'class' => 'ui_code_block' }),
	'footer' => $reload,
	});
&page_footer($return, $text{'hub_return'});
