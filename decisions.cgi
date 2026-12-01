#!/usr/bin/perl
# decisions.cgi
# Active decisions : local ones by default, every origin when searching for
# an address or choosing the community or blocklist origins

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

my $q = $in{'q'} // '';
$q =~ s/^\s+|\s+$//g;
my $qkind = $q ne '' ? &valid_ip($q) : undef;
my $origin = $in{'origin'} // '';
$origin = '' if ($origin !~ /^[\w:.\-]*$/);
my $all = $qkind || $origin =~ /^(CAPI|lists)/ ? 1 : 0;
my $decisions = &get_decisions({ 'all' => $all,
				 $qkind ? ( $qkind => $q ) : ( ) });
if ($origin) {
	$decisions = [ grep { $origin eq 'lists' ? $_->{'origin'} eq 'lists' :
			      $_->{'origin'} eq $origin } @$decisions ];
	}
if ($in{'type'} && $in{'type'} =~ /^\w+$/) {
	$decisions = [ grep { $_->{'type'} eq $in{'type'} } @$decisions ];
	}

&page_header('decisions');

# Active decisions per origin, from the engine metrics
my $by_origin = &active_decisions_by_origin();
my $lists = 0;
$lists += $by_origin->{$_} foreach (grep { /^lists:/ } keys %$by_origin);
my $local = ($by_origin->{'crowdsec'} || 0) + ($by_origin->{'cscli'} || 0) +
	    ($by_origin->{'console'} || 0) + ($by_origin->{'cscli-import'} || 0);
print &ui_stats([
	{ 'value' => &fmt_num($local), 'label' => $text{'dec_local'},
	  'desc' => $text{'dec_local_desc'}, 'icon' => 'shield',
	  'href' => 'decisions.cgi' },
	{ 'value' => &fmt_num($by_origin->{'CAPI'} || 0), 'label' => $text{'dec_capi'},
	  'desc' => $text{'dec_capi_desc'}, 'icon' => 'globe',
	  'href' => 'decisions.cgi?origin=CAPI' },
	{ 'value' => &fmt_num($lists), 'label' => $text{'dec_lists'},
	  'desc' => $text{'dec_lists_desc'}, 'icon' => 'book',
	  'href' => 'decisions.cgi?origin=lists' },
	{ 'value' => &fmt_num($local + ($by_origin->{'CAPI'} || 0) + $lists),
	  'label' => $text{'dec_total'}, 'icon' => 'check-circle',
	  'desc' => $text{'dec_total_desc'} },
	], { 'min' => '160px' });

# Search and filters
my %origins = map { $_->{'origin'} => 1 } @$decisions;
my @oopts = ( [ '', $text{'dec_origin_local'} ],
	      [ 'crowdsec', &origin_label('crowdsec') ],
	      [ 'cscli', &origin_label('cscli') ],
	      [ 'cscli-import', &origin_label('cscli-import') ],
	      [ 'console', &origin_label('console') ],
	      [ 'CAPI', &origin_label('CAPI') ],
	      [ 'lists', $text{'dec_lists'} ] );
my $search = &ui_form_start('decisions.cgi', 'get').
	&ui_cluster([
		&ui_search({ 'name' => 'q', 'value' => $q, 'width' => '16em',
			     'placeholder' => $text{'dec_search_ph'},
			     'clear_href' => $q ne '' ? 'decisions.cgi' : undef }),
		&ui_select('origin', $origin, \@oopts),
		&ui_select('type', $in{'type'} // '', [ [ '', $text{'dec_type_any'} ],
			map { [ $_, $text{'type_'.$_} ] } ('ban', 'captcha', 'throttle') ]),
		&ui_action_button($text{'dec_search'}, 'primary',
				  { 'type' => 'submit', 'icon' => 'search' }),
		], { 'class' => 'ui_cluster_small', 'gap' => '6px' }).
	&ui_form_end();
my $tools = &can_edit() ? &ui_cluster([
	&ui_dialog_button($text{'dec_add'}, 'ban_dialog', 'danger',
			  { 'icon' => 'plus' }),
	&ui_dialog_button($text{'dec_import'}, 'import_dialog', 'neutral',
			  { 'icon' => 'upload' }),
	], { 'gap' => '6px' }) : '';
print &ui_cluster([ $search, $tools ], { 'align' => 'between' });

if ($qkind) {
	my $blocked = grep { $_->{'type'} eq 'ban' } @$decisions;
	print &ui_alert_box($blocked ?
		&text('dec_check_yes', &html_escape($q), scalar(@$decisions)) :
		&text('dec_check_no', &html_escape($q)),
		$blocked ? 'warn' : 'success');
	}
elsif ($q ne '') {
	print &ui_alert_box(&text('dec_eq', &html_escape($q)), 'danger');
	}

# Group decisions by value
my (%g, @order);
foreach my $d (sort { $b->{'expires'} <=> $a->{'expires'} } @$decisions) {
	my $k = $d->{'scope'}.':'.$d->{'value'};
	push(@order, $k) if (!$g{$k});
	push(@{$g{$k}}, $d);
	}
my $size = $config{'page_size'} || 30;
my ($sl, $pages, $page) = &page_slice(\@order, $in{'page'}, $size);
my @slice = @$sl;

my @rows;
foreach my $k (@slice) {
	my @ds = @{$g{$k}};
	my $d = $ds[0];
	my $left = $d->{'expires'} - time();
	my $details = &ui_dl([
		[ $text{'dim_country'}, &flag($d->{'country'}) ],
		[ $text{'dim_as'}, &html_escape(join(' ', grep { $_ }
			($d->{'as_number'} ? 'AS'.$d->{'as_number'} : ''),
			$d->{'as_name'}) || '-') ],
		[ $text{'dec_created'}, &html_escape(&fmt_time($d->{'created'})) ],
		[ $text{'dec_ids'}, join(' ', map { $_->{'alert'} && $_->{'origin'} !~ /^(CAPI|lists)$/ ?
				&ui_tag('a', &html_escape($_->{'id'}),
					{ 'href' => 'alert.cgi?id='.&urlize($_->{'alert'}) }) :
				&html_escape($_->{'id'}) } @ds) ],
		]);
	push(@rows, [
		{ 'type' => 'checkbox', 'name' => 'd', 'value' => $d->{'value'} },
		&ui_details({ 'html' => 1, 'class' => 'inline inlined',
			      'title' => &html_escape($d->{'value'}),
			      'content' => $details }).
		  ' '.&ui_badge($d->{'scope'}, 'neutral', { 'small' => 1, 'icon' => '' }),
		&ui_badge($d->{'type'}, $d->{'type'} eq 'ban' ? 'danger' : 'warning',
			  { 'small' => 1 }),
		$left > 0 ? &ui_badge(&fmt_span($left), $left < 1800 ? 'warning' : 'neutral',
				      { 'small' => 1, 'icon' => 'clock' }) :
			    &ui_badge($text{'alert_expired'}, 'neutral', { 'small' => 1 }),
		&html_escape(&behavior_label($d->{'scenario'})),
		&ui_chip(&origin_label($d->{'origin'} eq 'lists' ?
				       'lists:'.$d->{'scenario'} : $d->{'origin'})),
		scalar(@ds),
		&source_actions($d->{'value'}, 'decisions.cgi'),
		]);
	}

my $heads = [ '', $text{'dec_col_value'}, $text{'dec_col_type'},
	      $text{'dec_col_expires'}, $text{'dec_col_reason'},
	      $text{'dec_col_origin'}, $text{'dec_col_count'}, '' ];
my $self = sub { 'decisions.cgi?q='.&urlize($q).'&origin='.&urlize($origin).
		 '&type='.&urlize($in{'type'} // '').'&page='.$_[0] };
my $table;
if (!@rows) {
	$table = &ui_empty_state({ 'icon' => 'shield', 'title' => $text{'dec_none'},
				   'desc' => $text{'dec_none_desc'} });
	}
elsif (&can_edit()) {
	$table = &ui_form_columns_table('decision_save.cgi',
		[ [ 'delete_sel', $text{'dec_delete_sel'}, undef, 0,
		    "data-ui-confirm='".&quote_escape($text{'dec_delete_sel_confirm'}).
		    "' data-ui-confirm-state='danger'" ] ],
		1, undef, [ [ 'action', 'delete' ], [ 'return', &$self($page) ] ],
		$heads, 100, \@rows, undef, 0, undef, undef, 0);
	}
else {
	shift(@$heads);
	shift(@$_) foreach (@rows);
	$table = &ui_columns_table($heads, 100, \@rows);
	}
print &ui_card({
	'body' => &ui_stack([
		&ui_tag('div', $table, { 'class' => 'ui_table_scroll' }),
		&ui_cluster([ &html_escape(&text('dec_showing', scalar(@slice),
						  scalar(@order))),
			      &ui_pager({ 'page' => $page, 'pages' => $pages,
					  'url' => $self }) ],
			    { 'align' => 'between' }),
		], { 'class' => 'ui_table_layout' }),
	});
print &ui_note($text{'dec_sync_note'});

# Dialogs
print &ban_dialog('decisions.cgi');
print &allow_dialog('decisions.cgi');
if (&can_edit()) {
	print &ui_dialog({
		'id' => 'import_dialog',
		'title' => $text{'dec_import'},
		'icon' => 'upload',
		'form' => 'decision_save.cgi',
		'desc' => $text{'dec_import_desc'},
		'body' => &ui_hidden('action', 'import').
			  &ui_stack([
				&ui_field($text{'dec_import_values'},
					  &ui_textarea('values', '', 8, 50),
					  { 'for' => 'values',
					    'help' => $text{'dec_import_help'} }),
				&ui_field($text{'ban_type'},
					  &ui_select('type', 'ban', [ map { [ $_, $text{'type_'.$_} ] }
						('ban', 'captcha', 'throttle') ]),
					  { 'for' => 'type' }),
				&ui_field($text{'ban_duration'},
					  &ui_select('duration', '24h', [ map { [ $_, $text{'dur_'.$_} ] }
						('1h', '4h', '24h', '168h', '720h', '8760h') ]),
					  { 'for' => 'duration' }),
				&ui_field($text{'ban_reason'},
					  &ui_textbox('reason', 'webmin import', 40, 0, 128),
					  { 'for' => 'reason' }),
				], { 'gap' => '10px' }),
		'buttons' => [ { 'label' => $text{'dec_import_ok'}, 'state' => 'danger',
				 'icon' => 'upload' } ],
		'close' => $text{'cancel'},
		'width' => '40em',
		});
	}
&page_footer();
