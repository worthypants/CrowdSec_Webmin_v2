#!/usr/bin/perl
# alerts.cgi
# Alerts explorer : period, filters on any dimension, breakdowns, timeline,
# origin map, and the alerts grouped by source or one per row

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config, @DIMENSIONS);
&ReadParse();

# Period : a named one, or an absolute range from the attack surges page
my $now = time();
my ($period, $from, $to);
if ($in{'from'} && $in{'from'} =~ /^\d+$/ && $in{'to'} && $in{'to'} =~ /^\d+$/) {
	($from, $to) = ($in{'from'}, $in{'to'});
	$period = '';
	}
else {
	$period = &valid_period($in{'period'});
	my $secs = &period_seconds($period);
	$to = $now;
	$from = $secs ? $now - $secs : 0;
	}
my %opts;
$opts{'since'} = $now - $from if ($from);
$opts{'until'} = $now - $to if ($to < $now - 60);
my $raw = &get_alerts(\%opts);
$from ||= @$raw ? $raw->[-1]->{'start'} : $now - 86400;

# Filters
my %filters;
foreach my $d (@DIMENSIONS) {
	my $v = $in{'f_'.$d};
	$filters{$d} = $v if (defined($v) && $v ne '');
	}
# test=1 shows test traffic; an unticked switch sends only test_sent
my $notest = defined($in{'test'}) ? ($in{'test'} ? 0 : 1) :
	     $in{'test_sent'} ? 1 : $config{'exclude_test'};
my $alerts = &filter_alerts($raw, \%filters, $notest);
my $group = defined($in{'group'}) ? ($in{'group'} ? 1 : 0) : 1;
my $view = ($in{'view'} || '') eq 'map' ? 'map' : 'table';
my @bd = grep { &indexof($_, @DIMENSIONS) >= 0 }
	      split(/,/, $in{'bd'} || 'ip,scenario,country,behavior');

# Parameters that every link on this page carries over
my %keep = ( %{{ map { ('f_'.$_ => $filters{$_}) } keys %filters }},
	     'period' => $period, 'from' => $period ? undef : $from,
	     'to' => $period ? undef : $to, 'group' => $group,
	     'test' => $notest ? 0 : 1, 'bd' => join(',', @bd),
	     'view' => $view );
my $self = sub {
	my (%over) = @_;
	my %p = ( %keep, %over );
	return 'alerts.cgi?'.join('&', map { &urlize($_).'='.&urlize($p{$_}) }
		grep { defined($p{$_}) && $p{$_} ne '' } sort keys %p);
	};

&page_header('alerts');

# Period and view controls
my $period_html = $period ?
	&period_bar('alerts.cgi', $period, { %keep, 'period' => undef }) :
	&ui_cluster([ &ui_badge(&text('alerts_range', &fmt_time($from),
				      &fmt_time($to)), 'info', { 'icon' => 'clock' }),
		      &ui_tag('a', &html_escape($text{'alerts_range_clear'}),
			      { 'href' => &$self('from' => '', 'to' => '',
						 'period' => '24h') }) ]);
my $view_html = &ui_cluster([
	&ui_action_button($text{'alerts_view_table'},
		$view eq 'table' ? 'primary' : 'neutral',
		{ 'href' => &$self('view' => 'table'), 'size' => 'small',
		  'icon' => 'menu' }),
	&ui_action_button($text{'alerts_view_map'},
		$view eq 'map' ? 'primary' : 'neutral',
		{ 'href' => &$self('view' => 'map'), 'size' => 'small',
		  'icon' => 'globe' }),
	&ui_action_button($text{'alerts_csv'}, 'neutral',
		{ 'href' => 'alerts_csv.cgi?'.(&$self() =~ /\?(.*)$/)[0],
		  'size' => 'small', 'icon' => 'download' }),
	&ui_action_button($text{'alerts_refresh'}, 'neutral',
		{ 'href' => &$self(), 'size' => 'small', 'icon' => 'refresh' }),
	], { 'gap' => '4px' });
print &ui_cluster([ $period_html, $view_html ], { 'align' => 'between' });

# Filter form, with the values present in the period as choices
my @fields;
push(@fields, &ui_field($text{'dim_ip'},
	&ui_textbox('f_ip', $filters{'ip'}, 20, 0, 64,
		    "placeholder='".&quote_escape($text{'alerts_ip_ph'})."'"),
	{ 'for' => 'f_ip' }));
foreach my $d ('scenario', 'country', 'as', 'behavior', 'mitre', 'service',
	       'origin', 'scope', 'machine') {
	my $c = &count_values($raw, $d);
	next if (!%$c);
	my @opts = ( [ '', $text{'alerts_any'} ] );
	foreach my $t (&top_values($c, 200)) {
		next if ($t->[0] eq '-');
		my $label = $d eq 'behavior' ? &behavior_label($t->[0]) :
			    $d eq 'origin' ? &origin_label($t->[0]) : $t->[0];
		push(@opts, [ $t->[0], "$label ($t->[1])" ],
			    [ '!'.$t->[0], &text('alerts_not', $label) ]);
		}
	push(@fields, &ui_field($text{'dim_'.$d},
		&ui_select('f_'.$d, $filters{$d}, \@opts, 1, 0, 1),
		{ 'for' => 'f_'.$d }));
	}
my $hidden = join('', map { &ui_hidden($_, $keep{$_}) }
		      grep { defined($keep{$_}) && $keep{$_} ne '' &&
			     $_ !~ /^f_/ && $_ ne 'test' } sort keys %keep);
my @chips;
foreach my $d (sort keys %filters) {
	my $v = $filters{$d};
	my $neg = $v =~ /^!/;
	(my $plain = $v) =~ s/^!//;
	push(@chips, &ui_tag('a', &ui_chip(&text($neg ? 'alerts_chip_not' :
						   'alerts_chip',
						 $text{'dim_'.$d}, $plain),
					   { 'icon' => 'x' }),
			     { 'href' => &$self('f_'.$d => ''),
			       'title' => $text{'alerts_chip_remove'} }));
	}
print &ui_card({
	'title' => $text{'alerts_filters'},
	'actions' => @chips ?
		&ui_tag('a', &html_escape($text{'alerts_clear'}),
			{ 'href' => 'alerts.cgi?period='.($period || '24h') }) :
		undef,
	'body' => &ui_form_start('alerts.cgi', 'get').$hidden.
		  &ui_grid(\@fields, { 'min' => '200px' }).
		  &ui_cluster([
			&ui_toggle({ 'name' => 'test', 'checked' => $notest ? 0 : 1,
				     'value' => 1, 'label' => $text{'alerts_show_test'} }),
			&ui_hidden('test_sent', 1),
			&ui_action_button($text{'alerts_apply'}, 'primary',
				{ 'type' => 'submit', 'icon' => 'filter' }),
			], { 'align' => 'end' }).
		  &ui_form_end().
		  (@chips ? &ui_cluster(\@chips, { 'gap' => '6px' }) : ''),
	});

# Headline numbers
my $ips = &count_values($alerts, 'ip');
my $decisions = 0;
$decisions += scalar(@{$_->{'decisions'}}) foreach (@$alerts);
print &ui_stats([
	{ 'value' => scalar(@$alerts), 'label' => $text{'alerts_total'},
	  'icon' => 'warning',
	  'desc' => @$alerts == @$raw ? undef :
		    &text('alerts_hidden', @$raw - @$alerts) },
	{ 'value' => scalar(keys %$ips), 'label' => $text{'alerts_sources'},
	  'icon' => 'globe' },
	{ 'value' => scalar(keys %{&count_values($alerts, 'scenario')}),
	  'label' => $text{'alerts_scenarios'}, 'icon' => 'star' },
	{ 'value' => scalar(grep { $_ ne '-' }
			    keys %{&count_values($alerts, 'country')}),
	  'label' => $text{'alerts_countries'}, 'icon' => 'globe' },
	{ 'value' => $decisions, 'label' => $text{'alerts_decisions'},
	  'icon' => 'shield' },
	], { 'min' => '140px' });
if (@$raw >= $config{'max_alerts'}) {
	print &ui_alert_box(&text('alerts_capped', $config{'max_alerts'}), 'warn');
	}

if ($view eq 'map') {
	# Origin map from the GeoIP coordinates of each source
	my %pts;
	foreach my $a (@$alerts) {
		next if (!defined($a->{'lat'}) || !defined($a->{'lon'}));
		my $k = sprintf("%.1f,%.1f", $a->{'lat'}, $a->{'lon'});
		$pts{$k} ||= { 'lat' => $a->{'lat'}, 'lon' => $a->{'lon'},
			       'count' => 0, 'sources' => { },
			       'country' => $a->{'country'} };
		$pts{$k}->{'count'}++;
		$pts{$k}->{'sources'}->{$a->{'value'}}++;
		}
	my @points = map { { %$_, 'label' => &text('alerts_map_tip',
				$_->{'country'} || '-', $_->{'count'},
				scalar(keys %{$_->{'sources'}})) } } values %pts;
	print &ui_grid([
		&ui_card({ 'title' => $text{'geo_title'},
			   'desc' => $text{'geo_desc'},
			   'body' => @points ? &geo_chart(\@points,
				&count_values($alerts, 'country')) :
				&ui_empty_state({ 'icon' => 'globe',
						  'title' => $text{'geo_none'} }) }),
		&ui_stack([ &breakdown_card($alerts, 'country',
					    scalar(@$alerts), \%keep),
			    &breakdown_card($alerts, 'as',
					    scalar(@$alerts), \%keep) ]),
		], { 'template' => 'minmax(0, 2fr) minmax(260px, 1fr)' });
	&page_footer();
	exit;
	}

# Timeline, stacked by scenario
my ($buckets, $series) = &time_buckets($alerts, $from, $to,
	$to - $from <= 3600 ? 12 : $to - $from <= 86400 ? 24 : 30,
	'scenario', 5);
print &ui_card({
	'title' => $text{'alerts_timeline'},
	'body' => &bar_chart($buckets, $series,
			     { 'title' => $text{'alerts_timeline'} }),
	});

# Breakdowns, with a menu to add or remove dimensions
my @bd_items = map {
	my $d = $_;
	my $on = &indexof($d, @bd) >= 0;
	{ 'label' => $text{'dim_'.$d}, 'icon' => $on ? 'check' : 'plus',
	  'href' => &$self('bd' => join(',', $on ? grep { $_ ne $d } @bd :
						   ( @bd, $d ))) }
	} @DIMENSIONS;
print &ui_section_title($text{'alerts_breakdowns'}, {
	'actions' => &ui_dropdown($text{'alerts_bd_menu'}, \@bd_items,
				  { 'icon' => 'plus', 'size' => 'small',
				    'align' => 'end' }) });
print &ui_grid([ map { &breakdown_card($alerts, $_, scalar(@$alerts), \%keep) }
		     @bd ], { 'min' => '280px' }) if (@bd);

# The alerts themselves
my $page = $in{'page'} && $in{'page'} =~ /^\d+$/ ? $in{'page'} : 1;
my $size = $config{'page_size'} || 30;
my @rows;
my $count_label;
if ($group) {
	my $groups = &group_alerts_by_source($alerts);
	my ($sl, $pages);
	($sl, $pages, $page) = &page_slice($groups, $page, $size);
	my @slice = @$sl;
	foreach my $g (@slice) {
		my $s = $g->{'sample'};
		my @sc = map { &ui_tag('a', &ui_chip(&text('alerts_sc_count',
				$g->{'scenarios'}->{$_}, $_)),
				{ 'href' => &$self('f_scenario' => $_) }) }
			 sort { $g->{'scenarios'}->{$b} <=> $g->{'scenarios'}->{$a} }
			 keys %{$g->{'scenarios'}};
		push(@rows, [
			&ui_tag('strong', &html_escape(&fmt_ago($g->{'last'}))).'<br>'.
			  &ui_note(&text('alerts_group_span', scalar(@{$g->{'alerts'}}),
					 &fmt_time($g->{'first'}))),
			&source_html($s),
			&ui_cluster(\@sc, { 'gap' => '4px' }),
			$g->{'decisions'} ? &ui_badge(&text('alerts_ndec', $g->{'decisions'}),
						      'danger', { 'small' => 1 }) : '-',
			&ui_cluster([
				&ui_tag('a', &html_escape(&text('alerts_view_n',
					scalar(@{$g->{'alerts'}}))),
					{ 'href' => &$self('f_ip' => $g->{'value'},
							   'group' => 0, 'page' => '') }),
				&source_actions($g->{'value'}, &$self()),
				], { 'gap' => '6px', 'align' => 'end' }),
			]);
		}
	$count_label = &text('alerts_showing_groups', scalar(@slice),
			     scalar(@$groups));
	&print_table([ $text{'alerts_col_when'}, $text{'alerts_col_source'},
		       $text{'alerts_col_scenarios'}, $text{'alerts_col_decisions'},
		       '' ], \@rows, $page, $pages, $count_label, $self, $group);
	}
else {
	my ($sl, $pages);
	($sl, $pages, $page) = &page_slice($alerts, $page, $size);
	my @slice = @$sl;
	foreach my $a (@slice) {
		my @dt = map { $_->{'type'} } @{$a->{'decisions'}};
		push(@rows, [
			&ui_tag('a', &html_escape(&fmt_time($a->{'start'})),
				{ 'href' => 'alert.cgi?id='.&urlize($a->{'id'}) }),
			&source_html($a),
			&ui_tag('a', &html_escape($a->{'scenario'}),
				{ 'href' => 'alert.cgi?id='.&urlize($a->{'id'}) }).
			  '<br>'.&ui_chip(&origin_label($a->{'origin'})),
			@dt ? &ui_badge(&text('alerts_ndec_type', scalar(@dt),
					      join(', ', &unique(@dt))),
					'danger', { 'small' => 1 }) : '-',
			&ui_cluster([ &ui_action_button('', 'neutral',
					{ 'href' => 'alert.cgi?id='.&urlize($a->{'id'}),
					  'icon' => 'search', 'size' => 'small',
					  'title' => $text{'alerts_inspect'} }),
				      &source_actions($a->{'value'}, &$self()) ],
				    { 'gap' => '6px', 'align' => 'end' }),
			]);
		}
	$count_label = &text('alerts_showing', scalar(@slice), scalar(@$alerts));
	&print_table([ $text{'alerts_col_time'}, $text{'alerts_col_source'},
		       $text{'alerts_col_scenario'}, $text{'alerts_col_decisions'},
		       '' ], \@rows, $page, $pages, $count_label, $self, $group);
	}

print &ui_note($text{'alerts_note'});
print &ban_dialog(&$self());
print &allow_dialog(&$self());
&page_footer();

# print_table(&headings, &rows, page, pages, label, &self, grouped)
# Prints the alerts table in a card with the grouping switch and page links
sub print_table
{
my ($heads, $rows, $page, $pages, $label, $self, $grouped) = @_;
my $switch = &ui_cluster([
	&ui_action_button($text{'alerts_grouped'}, $grouped ? 'primary' : 'neutral',
		{ 'href' => &$self('group' => 1, 'page' => ''), 'size' => 'small',
		  'icon' => '' }),
	&ui_action_button($text{'alerts_ungrouped'}, $grouped ? 'neutral' : 'primary',
		{ 'href' => &$self('group' => 0, 'page' => ''), 'size' => 'small',
		  'icon' => '' }),
	], { 'gap' => '0' });
my $table = @$rows ?
	&ui_tag('div', &ui_columns_table($heads, 100, $rows),
		{ 'class' => 'ui_table_scroll' }) :
	&ui_empty_state({ 'icon' => 'search', 'title' => $text{'alerts_none'},
			  'desc' => $text{'alerts_none_desc'} });
print &ui_card({
	'body' => &ui_stack([
		&ui_cluster([ &html_escape($label), $switch ],
			    { 'align' => 'between' }),
		$table,
		&ui_pager({ 'page' => $page, 'pages' => $pages,
			    'url' => sub { &$self('page' => $_[0]) } }),
		], { 'class' => 'ui_table_layout' }),
	});
}

# source_html(&alert)
# Returns the source of an alert : address, reputation of its scope, country
# and AS
sub source_html
{
my ($a) = @_;
my $v = $a->{'value'} || $a->{'ip'} || '-';
my $link = &ui_tag('a', &ui_tag('strong', &html_escape($v)),
		   { 'href' => 'alerts.cgi?period=all&group=0&f_ip='.&urlize($v) });
my @line = ( &flag($a->{'country'}) );
push(@line, &html_escape($a->{'as_name'})) if ($a->{'as_name'});
my $scope = $a->{'scope'} && $a->{'scope'} !~ /^ip$/i ?
	' '.&ui_badge($a->{'scope'}, 'info', { 'small' => 1, 'icon' => '' }) : '';
return $link.$scope.'<br>'.&ui_note(join(' &middot; ', @line));
}
