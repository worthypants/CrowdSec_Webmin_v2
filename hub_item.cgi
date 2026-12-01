#!/usr/bin/perl
# hub_item.cgi
# One hub item : description, version, contents, the collections it belongs
# to, its activity and its file

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config, @HUB_TYPES);
&ReadParse();

my $type = $in{'type'};
&valid_hub_type($type) || &error($text{'hub_etype'});
my $name = $in{'name'};
&valid_hub_name($name) || &error($text{'hub_ename'});
my $item = &cscli_json($type, 'inspect', $name, '--no-metrics');
ref($item) eq 'HASH' || &error(&text('hub_egone', &html_escape($name)));

&page_header('hub', &html_escape($name));
print &ui_breadcrumb([ [ $text{'nav_hub'}, 'hub.cgi' ],
		       [ $text{'hub_'.$type}, "hub.cgi?type=$type" ],
		       { 'label' => $name } ]);

my $installed = $item->{'installed'} ? 1 : 0;
my @state;
push(@state, &ui_badge($installed ? $text{'hub_flag_enabled'} : $text{'hub_flag_disabled'},
		       $installed ? 'success' : 'neutral'));
push(@state, &ui_badge($text{'hub_flag_update-available'}, 'warning'))
	if ($installed && !$item->{'up_to_date'});
push(@state, &ui_badge($text{'hub_flag_tainted'}, 'danger')) if ($item->{'tainted'});
push(@state, &ui_badge($text{'hub_flag_local'}, 'info')) if ($item->{'local'});
my ($author, $short) = split(/\//, $name, 2);
my @rows = (
	[ $text{'hub_col_status'}, join(' ', @state) ],
	[ $text{'hub_item_desc'}, &html_escape($item->{'description'} // '-') ],
	[ $text{'hub_item_author'}, &html_escape($author) ],
	[ $text{'hub_item_version'}, &html_escape(($item->{'local_version'} || '-').
		' / '.($item->{'version'} || '-')),
	  $text{'hub_item_version_help'} ],
	);
push(@rows, [ $text{'hub_item_file'}, &ui_code($item->{'local_path'}) ])
	if ($item->{'local_path'});
my $info = $type eq 'scenarios' ? &scenario_info($name) : undef;
if ($info) {
	push(@rows, [ $text{'dim_behavior'}, &html_escape(&behavior_label($info->{'behavior'}) || '-') ]);
	push(@rows, [ $text{'dim_mitre'}, @{$info->{'mitre'}} ?
		join(' ', map { &ui_chip($_) } @{$info->{'mitre'}}) : '-' ]);
	foreach my $k ('confidence', 'spoofable', 'service') {
		push(@rows, [ $text{'hub_item_'.$k}, &html_escape($info->{$k}) ])
			if (defined($info->{$k}));
		}
	}
if (ref($item->{'references'}) eq 'ARRAY' && @{$item->{'references'}}) {
	push(@rows, [ $text{'hub_item_refs'}, join('<br>', map {
		&ui_tag('a', &html_escape($_), { 'href' => $_, 'target' => '_blank',
						 'rel' => 'noopener' }) }
		grep { /^https?:\/\// } @{$item->{'references'}}) ]);
	}

my $actions = '';
if (&can_edit()) {
	my @b;
	if (!$installed) {
		push(@b, [ 'install', $text{'hub_install'}, 'success', 'download', undef ]);
		}
	else {
		push(@b, [ 'upgrade', $text{'hub_upgrade'}, 'warning', 'refresh', undef ])
			if (!$item->{'up_to_date'} || $item->{'tainted'});
		push(@b, [ 'remove', $text{'hub_remove'}, 'danger', 'trash',
			   $text{'hub_remove_confirm'} ]);
		}
	$actions = &ui_form_start('hub_save.cgi', 'post').
		   &ui_hidden('type', $type).&ui_hidden('name', $name).
		   &ui_hidden('return', "hub_item.cgi?type=$type&name=".&urlize($name)).
		   &ui_cluster([ map { &ui_action_button($_->[1], $_->[2],
				{ 'type' => 'submit', 'name' => 'action', 'value' => $_->[0],
				  'icon' => $_->[3], 'size' => 'small',
				  $_->[4] ? ( 'attrs' => { 'data-ui-confirm' => $_->[4],
						'data-ui-confirm-state' => 'danger' } ) : ( ) }) } @b ],
			       { 'gap' => '6px' }).
		   &ui_form_end();
	}
my $online = 'https://app.crowdsec.net/hub/author/'.&urlize($author).'/'.
	     $type.'/'.&urlize($short);
print &ui_card({
	'title' => $name,
	'actions' => $actions,
	'body' => &ui_dl(\@rows, { 'wide' => '25%' }),
	'footer' => &ui_tag('a', &html_escape($text{'hub_item_online'}),
			    { 'href' => $online, 'target' => '_blank', 'rel' => 'noopener' }),
	});

# Install command, as on the online hub
my $cmd = "sudo cscli $type install $name";
print &ui_card({
	'title' => $text{'hub_item_install'},
	'body' => &ui_tag('pre', &html_escape($cmd."\nsudo systemctl reload crowdsec"),
			  { 'class' => 'ui_code_block' }),
	});

# Contents of a collection, and the collections that include this item
my @content;
foreach my $t (@HUB_TYPES) {
	my $list = $item->{$t};
	next if (ref($list) ne 'ARRAY' || !@$list);
	push(@content, map { { 'title' => $_, 'icon' => 'file',
			       'desc' => $text{'hub_'.$t},
			       'href' => "hub_item.cgi?type=$t&name=".&urlize($_) } }
			   @$list);
	}
my $parents = ref($item->{'belongs_to_collections'}) eq 'ARRAY' ?
	      $item->{'belongs_to_collections'} : [ ];
my @cards;
push(@cards, &ui_card({ 'title' => &text('hub_item_content', scalar(@content)),
			'flush' => 1, 'body' => &ui_list(\@content, { 'flush' => 1 }) }))
	if (@content);
push(@cards, &ui_card({ 'title' => &text('hub_item_parents', scalar(@$parents)),
			'flush' => 1,
			'body' => &ui_list([ map { { 'title' => $_, 'icon' => 'archive',
				'href' => 'hub_item.cgi?type=collections&name='.&urlize($_) } }
				@$parents ], { 'flush' => 1 }) }))
	if (@$parents);
print &ui_grid(\@cards) if (@cards);

# Activity of a scenario since the engine started
if ($type eq 'scenarios' && $installed) {
	my $sm = (&get_metrics()->{'scenarios'} || { })->{$name} || { };
	print &ui_card({
		'title' => $text{'hub_item_activity'},
		'body' => &ui_stats([
			{ 'value' => &fmt_num($sm->{'overflow'} || 0),
			  'label' => $text{'health_col_overflow'},
			  'href' => 'alerts.cgi?period=all&f_scenario='.&urlize($name) },
			{ 'value' => &fmt_num($sm->{'pour'} || 0),
			  'label' => $text{'health_col_poured'} },
			{ 'value' => &fmt_num($sm->{'curr_count'} || 0),
			  'label' => $text{'health_col_current'} },
			{ 'value' => &fmt_num($sm->{'underflow'} || 0),
			  'label' => $text{'health_col_expired'} },
			], { 'min' => '140px', 'small' => 1 }),
		});
	}

# The item's file, if it is installed under the CrowdSec directory
my $file = $item->{'local_path'};
if ($file && -r $file && &is_under_directory($config{'crowdsec_dir'}, $file) &&
    -s $file < 512 * 1024) {
	print &ui_hidden_start(&text('hub_item_yaml', &html_escape($file)), 'yaml', 1,
			       "hub_item.cgi?type=$type&name=".&urlize($name));
	print &ui_tag('pre', &html_escape(&read_file_contents($file)),
		      { 'class' => 'ui_code_block' });
	print &ui_hidden_end('yaml');
	}
&page_footer('hub.cgi?type='.$type, $text{'hub_return'});
