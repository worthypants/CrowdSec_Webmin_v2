#!/usr/bin/perl
# hub.cgi
# Hub catalog : installed and available collections, scenarios, parsers,
# postoverflows, contexts and AppSec (WAF) items, with install, remove and
# upgrade

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config, @HUB_TYPES);
&ReadParse();

my $type = &valid_hub_type($in{'type'}) ? $in{'type'} : 'collections';
my $show = ($in{'show'} || '') eq 'all' ? 'all' : 'installed';
my $status = ($in{'status'} || '') =~ /^(update|tainted|local|disabled)$/ ?
	     $in{'status'} : '';
my $q = $in{'q'} // '';
$q =~ s/^\s+|\s+$//g;
my $hub = &get_hub($show eq 'all' || $status eq 'disabled' ? 1 : 0);
my $index = &get_hub_index();
my @items = @{$hub->{$type} || [ ]};
if ($status) {
	my $re = $status eq 'update' ? qr/update-available/ : qr/\Q$status\E/;
	@items = grep { my @f = &hub_item_flags($_); grep { $_ =~ $re } @f } @items;
	}
if ($q ne '') {
	@items = grep { index(lc($_->{'name'}.' '.($_->{'description'} // '')),
			      lc($q)) >= 0 } @items;
	}
@items = sort { $a->{'name'} cmp $b->{'name'} } @items;

&page_header('hub');

# Counts of installed items, which are also the type buttons
my $inst = &get_hub();
my @type_buttons = map {
	&ui_action_button(&text('hub_type_n', $text{'hub_'.$_},
				scalar(@{$inst->{$_} || [ ]})),
		$_ eq $type ? 'primary' : 'neutral',
		{ 'href' => "hub.cgi?type=$_&show=$show", 'size' => 'small',
		  'icon' => '' }) } @HUB_TYPES;
print &ui_cluster(\@type_buttons, { 'gap' => '4px' });

my $search = &ui_form_start('hub.cgi', 'get').&ui_hidden('type', $type).
	&ui_cluster([
		&ui_search({ 'name' => 'q', 'value' => $q, 'width' => '16em',
			     'placeholder' => $text{'hub_search_ph'},
			     'clear_href' => $q ne '' ? "hub.cgi?type=$type&show=$show" : undef }),
		&ui_select('show', $show, [ [ 'installed', $text{'hub_show_installed'} ],
					    [ 'all', $text{'hub_show_all'} ] ]),
		&ui_select('status', $status, [ [ '', $text{'hub_status_any'} ],
			[ 'update', $text{'hub_status_update'} ],
			[ 'tainted', $text{'hub_status_tainted'} ],
			[ 'local', $text{'hub_status_local'} ],
			[ 'disabled', $text{'hub_status_disabled'} ] ]),
		&ui_action_button($text{'dec_search'}, 'primary',
				  { 'type' => 'submit', 'icon' => 'search' }),
		], { 'class' => 'ui_cluster_small', 'gap' => '6px' }).
	&ui_form_end();
my $tools = '';
if (&can_edit()) {
	$tools = &ui_form_start('hub_save.cgi', 'post').
		 &ui_hidden('return', "hub.cgi?type=$type&show=$show").
		 &ui_cluster([
			&ui_action_button($text{'hub_update'}, 'neutral',
				{ 'type' => 'submit', 'name' => 'action',
				  'value' => 'update', 'icon' => 'refresh' }),
			&ui_action_button($text{'hub_upgrade_all'}, 'warning',
				{ 'type' => 'submit', 'name' => 'action',
				  'value' => 'upgrade_all', 'icon' => 'download',
				  'attrs' => { 'data-ui-confirm' => $text{'hub_upgrade_all_confirm'} } }),
			], { 'gap' => '6px' }).
		 &ui_form_end();
	}
print &ui_cluster([ $search, $tools ], { 'align' => 'between' });

# Items table, one page at a time
my $size = $config{'page_size'} || 30;
my ($sl, $pages, $page) = &page_slice(\@items, $in{'page'}, $size);
my @slice = @$sl;
my @rows;
foreach my $i (@slice) {
	my @f = &hub_item_flags($i);
	my $installed = (grep { $_ eq 'enabled' } @f) ? 1 : 0;
	# cscli marks items that are not installed as update-available too
	@f = grep { $_ ne 'update-available' } @f if (!$installed);
	my $latest = $index->{$type}->{$i->{'name'}}->{'version'} // '';
	my @badges = map { &ui_badge($text{'hub_flag_'.$_} || $_,
		$_ eq 'enabled' ? 'success' : $_ eq 'update-available' ? 'warning' :
		$_ eq 'tainted' ? 'danger' : $_ eq 'local' ? 'info' : 'neutral',
		{ 'small' => 1 }) } @f;
	push(@rows, [
		{ 'type' => 'checkbox', 'name' => 'name', 'value' => $i->{'name'} },
		&ui_tag('a', &ui_tag('strong', &html_escape($i->{'name'})),
			{ 'href' => "hub_item.cgi?type=$type&name=".&urlize($i->{'name'}) }).
		  '<br>'.&ui_note(&html_escape($i->{'description'} // ''), 0),
		!$installed ? &html_escape($latest || '-') :
		  &html_escape($i->{'local_version'} || '-').
		  ($latest && $latest ne ($i->{'local_version'} // '') ?
			' &rarr; '.&html_escape($latest) : ''),
		join(' ', @badges),
		]);
	}
my $heads = [ '', $text{'hub_col_name'}, $text{'hub_col_version'},
	      $text{'hub_col_status'} ];
my $table;
if (!@rows) {
	$table = &ui_empty_state({ 'icon' => 'archive', 'title' => $text{'hub_none'},
		'desc' => $show eq 'installed' ? $text{'hub_none_desc'} : undef,
		'actions' => $show eq 'installed' ?
			&ui_link_button("hub.cgi?type=$type&show=all", $text{'hub_browse'}) : undef });
	}
elsif (&can_edit()) {
	$table = &ui_form_columns_table('hub_save.cgi',
		[ [ 'install', $text{'hub_install'} ],
		  [ 'upgrade', $text{'hub_upgrade'} ],
		  [ 'remove', $text{'hub_remove'}, undef, 0,
		    "data-ui-confirm='".&quote_escape($text{'hub_remove_confirm'}).
		    "' data-ui-confirm-state='danger'" ] ],
		1, undef, [ [ 'type', $type ], [ 'return', "hub.cgi?type=$type&show=$show" ] ],
		$heads, 100, \@rows, undef, 0, undef, undef, 0);
	}
else {
	shift(@$heads);
	shift(@$_) foreach (@rows);
	$table = &ui_columns_table($heads, 100, \@rows);
	}
print &ui_card({
	'title' => $text{'hub_'.$type},
	'desc' => $text{'hub_desc_'.$type},
	'body' => &ui_stack([
		&ui_tag('div', $table, { 'class' => 'ui_table_scroll' }),
		&ui_cluster([ &html_escape(&text('hub_showing', scalar(@slice),
						  scalar(@items))),
			      &ui_pager({ 'page' => $page, 'pages' => $pages,
				'url' => sub { "hub.cgi?type=$type&show=$show&status=$status&q=".
					       &urlize($q)."&page=$_[0]" } }) ],
			    { 'align' => 'between' }),
		], { 'class' => 'ui_table_layout' }),
	});
print &ui_note($text{'hub_reload_note'});
&page_footer();
