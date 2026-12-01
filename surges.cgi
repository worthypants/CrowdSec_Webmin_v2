#!/usr/bin/perl
# surges.cgi
# Attack surges : hours in which alerts rose well above the normal rate,
# merged into surges with the engines, scenarios and sources involved

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

my $range = ($in{'range'} || '') =~ /^(7d|30d)$/ ? $in{'range'} : '30d';
my $span = $range eq '7d' ? 7 * 86400 : 30 * 86400;
my $now = time();
my $alerts = &filter_alerts(&get_alerts({ 'since' => $span }), { },
			    $config{'exclude_test'});
my ($buckets, $surges) = &find_surges($alerts, $now - $span, $now);

&page_header('surges');
print &ui_cluster([
	&ui_note(&text('surge_rule', $config{'surge_factor'}, $config{'surge_min'})),
	&ui_cluster([ map { &ui_action_button($text{'met_range_'.$_},
				$_ eq $range ? 'primary' : 'neutral',
				{ 'href' => "surges.cgi?range=$_", 'size' => 'small',
				  'icon' => '' }) } ('7d', '30d') ], { 'gap' => '4px' }),
	], { 'align' => 'between' });

my $in_surges = 0;
my %machines;
foreach my $s (@$surges) {
	$in_surges += scalar(@{$s->{'alerts'}});
	$machines{$_}++ foreach (keys %{$s->{'machines'}});
	}
print &ui_stats([
	{ 'value' => scalar(@$surges), 'label' => $text{'surge_count'},
	  'icon' => 'warning', 'state' => @$surges ? 'warning' : 'success' },
	{ 'value' => $in_surges, 'label' => $text{'surge_alerts'},
	  'desc' => &text('surge_of', scalar(@$alerts)), 'icon' => 'star' },
	{ 'value' => scalar(keys %machines), 'label' => $text{'surge_engines'},
	  'icon' => 'server' },
	{ 'value' => @$surges ? &fmt_ago($surges->[0]->{'start'}) : '-',
	  'label' => $text{'surge_latest'}, 'icon' => 'clock' },
	], { 'min' => '170px' });

# Hourly alerts, with the surge hours shaded
my @b = map { { 'label' => &fmt_time($_->{'start'}),
		'values' => { $text{'surge_series'} => scalar(@{$_->{'alerts'}}) },
		'highlight' => $_->{'surge'} } } @$buckets;
my $every = int(@b / 6) || 1;
for(my $i=0; $i<@b; $i+=$every) {
	$b[$i]->{'axis'} = POSIX::strftime('%d %b', localtime($buckets->[$i]->{'start'}));
	}
print &ui_card({
	'title' => $text{'surge_history'},
	'desc' => $text{'surge_history_desc'},
	'body' => &bar_chart(\@b, [ $text{'surge_series'} ], { 'legend' => 0 }),
	});

# Surge details
my @rows;
foreach my $s (@$surges) {
	my $n = scalar(@{$s->{'alerts'}});
	my $hours = ($s->{'end'} - $s->{'start'}) / 3600 || 1;
	my $base = $s->{'baseline'} || 1;
	my $inc = int(($n / $hours - $base) * 100 / $base);
	my @sc = &top_values($s->{'scenarios'}, 3);
	my @ip = &top_values($s->{'sources'}, 3);
	push(@rows, [
		&html_escape(&fmt_time($s->{'start'})),
		&html_escape(&fmt_time($s->{'end'})),
		$n,
		&ui_badge("+$inc%", $inc > 500 ? 'danger' : 'warning', { 'small' => 1 }),
		join(' ', map { &ui_chip("$_->[0] ($_->[1])") } @sc),
		join(' ', map { &ui_chip("$_->[0] ($_->[1])") } @ip),
		scalar(keys %{$s->{'machines'}}),
		&ui_action_button($text{'surge_view'}, 'neutral',
			{ 'href' => "alerts.cgi?from=$s->{'start'}&to=$s->{'end'}&group=1",
			  'size' => 'small', 'icon' => 'arrow-right', 'icon_after' => 1 }),
		]);
	}
print &ui_card({
	'title' => $text{'surge_details'},
	'body' => @rows ?
		&ui_tag('div', &ui_columns_table([ $text{'surge_col_start'},
			$text{'surge_col_end'}, $text{'surge_col_alerts'},
			$text{'surge_col_increase'}, $text{'surge_col_scenarios'},
			$text{'surge_col_sources'}, $text{'surge_col_engines'}, '' ],
			100, \@rows), { 'class' => 'ui_table_scroll' }) :
		&ui_empty_state({ 'icon' => 'check-circle', 'title' => $text{'surge_none'},
				  'desc' => $text{'surge_none_desc'} }),
	});
print &ui_note($text{'surge_notify_note'});
&page_footer();
