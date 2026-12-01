#!/usr/bin/perl
# metrics.cgi
# Remediation metrics : traffic dropped by the bouncers per origin, its
# history from hourly snapshots, and the malicious intents being blocked

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

my $range = ($in{'range'} || '') =~ /^(24h|7d|30d)$/ ? $in{'range'} : '7d';
my %span = ( '24h' => 86400, '7d' => 7 * 86400, '30d' => 30 * 86400 );
my $metric = ($in{'metric'} || '') eq 'packets' ? 'packets' : 'bytes';
my $traffic = &bouncer_traffic();
my $processed = $traffic->{''} || { 'bytes' => 0, 'packets' => 0 };
delete($traffic->{''});
my ($dbytes, $dpackets, $ips) = (0, 0, 0);
foreach my $t (values %$traffic) {
	$dbytes += $t->{'bytes'};
	$dpackets += $t->{'packets'};
	$ips += $t->{'ips'};
	}

&page_header('metrics');

if (!%$traffic && !$processed->{'bytes'}) {
	print &ui_empty_state({ 'icon' => 'shield', 'title' => $text{'met_none'},
				'desc' => $text{'met_none_desc'},
				'actions' => &ui_link_button('hub.cgi?type=collections',
							     $text{'met_none_hub'}) });
	&page_footer();
	exit;
	}

# Totals since the bouncers last started
print &ui_section_title($text{'met_since_start'});
print &ui_stats([
	{ 'value' => &fmt_bytes($dbytes), 'label' => $text{'met_bytes'},
	  'icon' => 'download', 'state' => 'success',
	  'desc' => $processed->{'bytes'} ? &text('met_of_processed',
		sprintf("%.2f", $dbytes * 100 / $processed->{'bytes'}),
		&fmt_bytes($processed->{'bytes'})) : undef },
	{ 'value' => &fmt_num($dpackets), 'label' => $text{'met_packets'},
	  'icon' => 'shield', 'state' => 'success',
	  'desc' => $processed->{'packets'} ? &text('met_of_processed',
		sprintf("%.2f", $dpackets * 100 / $processed->{'packets'}),
		&fmt_num($processed->{'packets'})) : undef },
	{ 'value' => &fmt_num($ips), 'label' => $text{'met_ips'},
	  'icon' => 'globe', 'desc' => $text{'met_ips_desc'} },
	], { 'min' => '180px' });

# Share of the dropped traffic per origin
my @origins = sort { $traffic->{$b}->{$metric} <=> $traffic->{$a}->{$metric} }
		   keys %$traffic;
my $total = $metric eq 'bytes' ? $dbytes : $dpackets;
my $i = 0;
my @segments = map { $i++;
	{ 'value' => $traffic->{$_}->{$metric}, 'series' => ($i - 1) % 6 + 1,
	  'label' => &origin_label($_) } } grep { $traffic->{$_}->{$metric} } @origins;
my @orows = map {
	my $t = $traffic->{$_};
	[ &html_escape(&origin_label($_)),
	  &html_escape(&fmt_bytes($t->{'bytes'})),
	  &html_escape(&fmt_num($t->{'packets'})),
	  &html_escape(&fmt_num($t->{'ips'})),
	  &ui_progress($t->{$metric}, { 'max' => $total || 1, 'small' => 1 }) ]
	} @origins;
print &ui_card({
	'title' => $text{'met_by_origin'},
	'desc' => $text{'met_by_origin_desc'},
	'actions' => &metric_switch($range, $metric),
	'body' => ($total ? &ui_progress(0, { 'max' => $total, 'segments' => \@segments }) : '').
		  &ui_columns_table([ $text{'met_col_origin'}, $text{'met_col_bytes'},
				      $text{'met_col_packets'}, $text{'met_col_ips'},
				      $text{'met_col_share'} ], 100, \@orows),
	});

# History, from the snapshots taken every hour
my $rows = &load_history();
my $now = time();
my $from = $now - $span{$range};
my $nb = $range eq '24h' ? 24 : $range eq '7d' ? 7 : 30;
my $size = $span{$range} / $nb;
my (@buckets, %series, $covered);
for(my $b=0; $b<$nb; $b++) {
	my $s = $from + $b * $size;
	my ($d, $cov) = &history_delta($rows, $s, $s + $size);
	$covered += $cov;
	my %v;
	foreach my $o (keys %$d) {
		next if ($o eq '');
		my $n = $d->{$o}->{$metric eq 'bytes' ? 'b' : 'p'} || 0;
		next if (!$n);
		my $l = &origin_label($o);
		$v{$l} += $n;
		$series{$l} += $n;
		}
	push(@buckets, { 'label' => &fmt_time($s, 1).' '.
				    POSIX::strftime('%H:%M', localtime($s)),
			 'values' => \%v,
			 'axis' => $b % ($range eq '7d' ? 1 : $range eq '24h' ? 4 : 5) ? undef :
				POSIX::strftime($range eq '24h' ? '%H:%M' : '%d %b',
						localtime($s)) });
	}
my @slist = sort { $series{$b} <=> $series{$a} } keys %series;
my $hist_body;
if (!@$rows) {
	$hist_body = &ui_empty_state({ 'icon' => 'clock', 'title' => $text{'met_nohist'},
				       'desc' => $text{'met_nohist_desc'} });
	}
else {
	my $sum = 0;
	$sum += $_ foreach (values %series);
	$hist_body = &ui_stack([
		&ui_stat({ 'value' => $metric eq 'bytes' ? &fmt_bytes($sum) : &fmt_num($sum),
			   'label' => &text('met_in_range', $text{'met_range_'.$range}),
			   'small' => 1,
			   'desc' => $covered < $span{$range} * 0.9 ?
				&text('met_partial', &fmt_span($covered || 0)) : undef }),
		&bar_chart(\@buckets, \@slist, { 'title' => $text{'met_history'} }),
		]);
	}
my $snap_form = '';
if (&can_edit()) {
	$snap_form = &ui_form_start('snapshot_save.cgi', 'post').
		     &ui_hidden('enable', &snapshots_enabled() ? 0 : 1).
		     &ui_action_button(&snapshots_enabled() ? $text{'met_snap_off'} :
						$text{'met_snap_on'},
				       &snapshots_enabled() ? 'neutral' : 'primary',
				       { 'type' => 'submit', 'size' => 'small',
					 'icon' => 'clock' }).
		     &ui_form_end();
	}
print &ui_card({
	'title' => $text{'met_history'},
	'desc' => &snapshots_enabled() ? &text('met_snap_status_on', scalar(@$rows)) :
					 $text{'met_snap_status_off'},
	'actions' => &ui_cluster([ &range_switch($range, $metric), $snap_form ],
				 { 'gap' => '8px' }),
	'body' => $hist_body,
	});

# Malicious intents : the active decisions per behavior or scenario
my $reasons = &active_decisions_by_reason();
my %rt;
foreach my $r (keys %$reasons) {
	$rt{$r} += $_ foreach (values %{$reasons->{$r}});
	}
my $rtotal = 0;
$rtotal += $_ foreach (values %rt);
my @irows;
foreach my $r (sort { $rt{$b} <=> $rt{$a} } keys %rt) {
	push(@irows, &ui_progress($rt{$r}, {
		'max' => $rtotal || 1, 'inline' => 1,
		'label' => &behavior_label($r),
		'value' => &fmt_num($rt{$r}).' ('.join(', ', map { &origin_label($_) }
				sort keys %{$reasons->{$r}}).')' }));
	}
print &ui_card({
	'title' => $text{'met_intents'},
	'desc' => &text('met_intents_desc', &fmt_num($rtotal)),
	'body' => @irows ? &ui_stack(\@irows, { 'gap' => '6px' }) :
		  &ui_empty_state({ 'title' => $text{'met_nointents'} }),
	});

# Suggestions : blocklist subscriptions are managed in the online console
print &ui_card({
	'state' => 'info',
	'title_html' => &ui_svg_icon('info-circle').' '.&html_escape($text{'met_more_title'}),
	'body' => &html_escape($text{'met_more_body'}),
	'footer' => &ui_tag('a', &html_escape($text{'met_more_link'}),
			    { 'href' => 'https://app.crowdsec.net/blocklists',
			      'target' => '_blank', 'rel' => 'noopener' }),
	});
&page_footer();

# range_switch(range, metric)
# Returns the period buttons of the history chart
sub range_switch
{
my ($range, $metric) = @_;
return &ui_cluster([ map {
	&ui_action_button($text{'met_range_'.$_}, $_ eq $range ? 'primary' : 'neutral',
		{ 'href' => "metrics.cgi?range=$_&metric=$metric", 'size' => 'small',
		  'icon' => '' }) } ('24h', '7d', '30d') ], { 'gap' => '4px' });
}

# metric_switch(range, metric)
# Returns the bytes / packets buttons
sub metric_switch
{
my ($range, $metric) = @_;
return &ui_cluster([ map {
	&ui_action_button($text{'met_'.$_}, $_ eq $metric ? 'primary' : 'neutral',
		{ 'href' => "metrics.cgi?range=$range&metric=$_", 'size' => 'small',
		  'icon' => '' }) } ('bytes', 'packets') ], { 'gap' => '4px' });
}
