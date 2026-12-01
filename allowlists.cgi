#!/usr/bin/perl
# allowlists.cgi
# Centralized allowlists : trusted addresses and ranges that never get a
# decision, with expiry, plus a check of any address

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

my $lists = &get_allowlists();
my $check = $in{'check'} // '';
$check =~ s/^\s+|\s+$//g;

&page_header('allowlists');

# Check whether an address is allowed
my $mine = $ENV{'REMOTE_ADDR'} || '';
my $form = &ui_form_start('allowlists.cgi', 'get').
	&ui_cluster([
		&ui_search({ 'name' => 'check', 'value' => $check, 'width' => '16em',
			     'placeholder' => $text{'allow_check_ph'},
			     'clear_href' => $check ne '' ? 'allowlists.cgi' : undef }),
		&ui_action_button($text{'allow_check'}, 'primary',
				  { 'type' => 'submit', 'icon' => 'search' }),
		], { 'class' => 'ui_cluster_small', 'gap' => '6px' }).
	&ui_form_end();
my @tools;
if (&can_edit()) {
	push(@tools, &ui_dialog_button($text{'allow_create'}, 'create_dialog',
				       'success', { 'icon' => 'plus' }));
	push(@tools, &ui_dialog_button(&text('allow_mine', $mine), 'allow_dialog',
				       'neutral', { 'icon' => 'user',
						    'values' => { 'value' => $mine } }))
		if (&valid_ip($mine));
	}
print &ui_cluster([ $form, &ui_cluster(\@tools, { 'gap' => '6px' }) ],
		  { 'align' => 'between' });

if ($check ne '') {
	if (&valid_ip($check)) {
		my $out = &cscli_text('allowlists', 'check', $check);
		$out =~ s/\e\[[\d;]*m//g;
		my $hit = $out =~ /\bis allowlisted\b/i && $out !~ /\bnot allowlisted\b/i;
		print &ui_alert_box(&html_escape($out), $hit ? 'success' : 'info');
		}
	else {
		print &ui_alert_box(&text('dec_eq', &html_escape($check)), 'danger');
		}
	}

if (!@$lists) {
	print &ui_card({ 'body' => &ui_empty_state({
		'icon' => 'check-square',
		'title' => $text{'allow_none'},
		'desc' => $text{'allow_none_desc'},
		'actions' => &can_edit() && &valid_ip($mine) ?
			&ui_dialog_button(&text('allow_mine', $mine), 'allow_dialog',
					  'success', { 'icon' => 'user',
						       'values' => { 'value' => $mine } }) :
			undef }) });
	}

foreach my $l (@$lists) {
	(my $lid = 'al_'.$l->{'name'}) =~ s/\W/_/g;
	my @rows;
	foreach my $i (@{$l->{'items'}}) {
		my $expired = $i->{'expiration'} && $i->{'expiration'} < time();
		push(@rows, [
			&ui_code($i->{'value'}),
			&html_escape($i->{'description'} || '-'),
			$i->{'expiration'} ?
				&ui_badge(($expired ? $text{'allow_expired'} :
					   &text('allow_until', &fmt_time($i->{'expiration'}))),
					  $expired ? 'neutral' : 'info',
					  { 'small' => 1, 'icon' => 'clock' }) :
				&ui_badge($text{'allow_never'}, 'success', { 'small' => 1 }),
			&html_escape(&fmt_time($i->{'created'})),
			&can_edit() ?
				&ui_form_start('allowlist_save.cgi', 'post').
				&ui_hidden('action', 'remove').
				&ui_hidden('name', $l->{'name'}).
				&ui_hidden('value', $i->{'value'}).
				&ui_action_button('', 'danger',
					{ 'type' => 'submit', 'icon' => 'trash', 'size' => 'small',
					  'title' => $text{'allow_remove'},
					  'attrs' => { 'data-ui-confirm' =>
						&text('allow_remove_confirm', $i->{'value'}, $l->{'name'}),
						'data-ui-confirm-state' => 'danger' } }).
				&ui_form_end() : '',
			]);
		}
	my $actions = '';
	if (&can_edit()) {
		$actions = &ui_cluster([
			&ui_dialog_button($text{'allow_add'}, 'allow_dialog', 'success',
				{ 'icon' => 'plus', 'size' => 'small',
				  'values' => { 'name' => $l->{'name'}, 'value' => '' } }),
			&ui_dropdown('', [
				{ 'label' => $text{'allow_delete'}, 'icon' => 'trash',
				  'state' => 'danger', 'dialog' => 'delete_dialog',
				  'values' => { 'name' => $l->{'name'} } } ],
				{ 'icon' => 'ellipsis', 'caret' => 0, 'size' => 'small',
				  'align' => 'end', 'title' => $text{'act_more'} }),
			], { 'gap' => '6px' });
		}
	print &ui_card({
		'id' => $lid,
		'title' => $l->{'name'},
		'desc' => join(' - ', grep { $_ } $l->{'description'},
			       &text('allow_n', scalar(@{$l->{'items'}}))),
		'actions' => $actions,
		'body' => @rows ?
			&ui_stack([
				&ui_search({ 'name' => 'f_'.$l->{'name'}, 'width' => '14em',
					     'filter' => '#'.$lid,
					     'placeholder' => $text{'allow_filter'} }),
				&ui_tag('div', &ui_columns_table([ $text{'allow_col_value'},
					$text{'allow_col_comment'}, $text{'allow_col_expires'},
					$text{'allow_col_created'}, '' ], 100, \@rows),
					{ 'class' => 'ui_table_scroll' }),
				], { 'class' => 'ui_table_layout' }) :
			&ui_empty_state({ 'title' => $text{'allow_empty'} }),
		});
	}

# Parser whitelists from installed collections, which also skip traffic
my $wl = &get_metrics()->{'whitelists'};
if (ref($wl) eq 'HASH' && %$wl) {
	print &ui_note($text{'allow_parser_note'});
	}

print &allow_dialog('allowlists.cgi');
if (&can_edit()) {
	print &ui_dialog({
		'id' => 'create_dialog',
		'title' => $text{'allow_create'},
		'icon' => 'plus',
		'size' => 'small',
		'form' => 'allowlist_save.cgi',
		'body' => &ui_hidden('action', 'create').
			  &ui_stack([
				&ui_field($text{'allow_name'},
					  &ui_textbox('name', '', 30, 0, 64,
						      "required pattern='[\\w.\\-]+'"),
					  { 'for' => 'name', 'help' => $text{'allow_name_help'} }),
				&ui_field($text{'allow_desc_l'},
					  &ui_textbox('description', '', 40, 0, 128),
					  { 'for' => 'description' }),
				], { 'gap' => '10px' }),
		'buttons' => [ { 'label' => $text{'create'}, 'state' => 'success',
				 'icon' => 'check' } ],
		'close' => $text{'cancel'},
		});
	print &ui_dialog({
		'id' => 'delete_dialog',
		'title' => $text{'allow_delete'},
		'state' => 'danger',
		'icon' => 'trash',
		'size' => 'small',
		'form' => 'allowlist_save.cgi',
		'text' => $text{'allow_delete_confirm'},
		'body' => &ui_hidden('action', 'delete').&ui_hidden('name', ''),
		'buttons' => [ { 'label' => $text{'allow_delete'}, 'state' => 'danger',
				 'icon' => 'trash' } ],
		'close' => $text{'cancel'},
		'focus' => 'close',
		});
	}
&page_footer();
