#!/usr/bin/perl
# alert.cgi
# Details of one alert : source, scenario, decisions and the events that
# triggered it, with actions on the source

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();

my $a = &get_alert($in{'id'});
$a || &error($text{'alert_egone'});
my $info = &scenario_info($a->{'scenario'});
my $v = $a->{'value'} || $a->{'ip'};

&page_header('alerts', &html_escape($a->{'scenario'}));
print &ui_breadcrumb([ [ $text{'nav_alerts'}, 'alerts.cgi' ],
		       { 'label' => &text('alert_title', $a->{'id'}) } ]);

# Source and scenario side by side
my @src = (
	[ $text{'alert_value'}, &ui_code($v).' '.&source_actions($v, 'alert.cgi?id='.&urlize($a->{'id'})) ],
	[ $text{'alert_scope'}, &html_escape($a->{'scope'} || '-') ],
	);
push(@src, [ $text{'alert_ip'}, &ui_code($a->{'ip'}) ])
	if ($a->{'ip'} && $a->{'ip'} ne $v);
push(@src, [ $text{'alert_range'}, &ui_code($a->{'range'}) ]) if ($a->{'range'});
push(@src,
	[ $text{'dim_country'}, &flag($a->{'country'}) ],
	[ $text{'dim_as'}, &html_escape(join(' ', grep { $_ }
				($a->{'as_number'} ? 'AS'.$a->{'as_number'} : ''),
				$a->{'as_name'}) || '-') ]);
if (defined($a->{'lat'})) {
	push(@src, [ $text{'alert_coords'}, &html_escape("$a->{'lat'}, $a->{'lon'}") ]);
	}
my @sc = (
	[ $text{'dim_scenario'}, &ui_tag('a', &html_escape($a->{'scenario'}),
		{ 'href' => 'hub_item.cgi?type=scenarios&name='.&urlize($a->{'scenario'}) }) ],
	[ $text{'alert_message'}, &html_escape($a->{'message'}) ],
	[ $text{'dim_behavior'}, &html_escape(&behavior_label($info->{'behavior'}) || '-') ],
	[ $text{'dim_mitre'}, @{$info->{'mitre'}} ?
		join(' ', map { &ui_chip($_) } @{$info->{'mitre'}}) : '-' ],
	[ $text{'alert_kind'}, &ui_chip(&origin_label($a->{'origin'})).
			       ($a->{'simulated'} ? ' '.&ui_badge($text{'alert_simulated'}, 'warning') : '') ],
	[ $text{'alert_when'}, &html_escape(&fmt_time($a->{'start'}).' - '.
					    &fmt_time($a->{'stop'})) ],
	[ $text{'alert_events'}, &html_escape($a->{'events_count'}).
		($a->{'capacity'} ? ' '.&ui_note(&text('alert_bucket', $a->{'capacity'},
					&html_escape($a->{'leakspeed'}))) : '') ],
	[ $text{'dim_machine'}, &ui_code($a->{'machine'}) ],
	);
print &ui_grid([
	&ui_card({ 'title' => $text{'alert_source'}, 'body' => &ui_dl(\@src) }),
	&ui_card({ 'title' => $text{'alert_scenario'}, 'body' => &ui_dl(\@sc) }),
	]);

# Decisions taken for this alert
my @drows;
foreach my $d (@{$a->{'decisions'}}) {
	my $secs = &parse_duration($d->{'duration'});
	push(@drows, [
		&html_escape($d->{'id'}),
		&ui_badge($d->{'type'}, 'danger', { 'small' => 1 }),
		&html_escape("$d->{'scope'}: $d->{'value'}"),
		&html_escape(&origin_label($d->{'origin'})),
		defined($secs) && $secs > 0 ?
			&html_escape(&text('alert_expires', &fmt_span($secs))) :
			&ui_badge($text{'alert_expired'}, 'neutral', { 'small' => 1 }),
		&can_edit() && defined($secs) && $secs > 0 ?
			&ui_form_start('decision_save.cgi', 'post').
			&ui_hidden('action', 'delete').
			&ui_hidden('id', $d->{'id'}).
			&ui_hidden('return', 'alert.cgi?id='.$a->{'id'}).
			&ui_action_button($text{'alert_unban'}, 'danger',
				{ 'type' => 'submit', 'size' => 'small', 'icon' => 'trash',
				  'attrs' => { 'data-ui-confirm' =>
					&text('dec_delete_confirm', $d->{'value'}),
					'data-ui-confirm-state' => 'danger' } }).
			&ui_form_end() : '',
		]);
	}
print &ui_card({
	'title' => $text{'alert_decisions'},
	'body' => @drows ?
		&ui_columns_table([ $text{'dec_col_id'}, $text{'dec_col_type'},
				    $text{'dec_col_value'}, $text{'dec_col_origin'},
				    $text{'dec_col_expires'}, '' ], 100, \@drows) :
		&ui_empty_state({ 'icon' => 'shield', 'title' => $text{'alert_nodec'} }),
	});

# Context collected from the events
my %meta = %{$a->{'meta'}};
my @mrows = map { [ $_,
		    join(' ', map { &ui_code($_) } @{$meta{$_}}[0 .. ($#{$meta{$_}} > 19 ? 19 : $#{$meta{$_}})]).
		    (@{$meta{$_}} > 20 ? ' '.&ui_note(&text('alert_more', @{$meta{$_}} - 20)) : '') ] }
		  sort keys %meta;
print &ui_card({
	'title' => $text{'alert_context'},
	'body' => @mrows ? &ui_dl(\@mrows, { 'wide' => '30%' }) :
		  &ui_empty_state({ 'title' => $text{'alert_nometa'} }),
	});

# Individual events
my @erows;
foreach my $e (@{$a->{'events'}}) {
	my %m = map { $_->{'key'} => $_->{'value'} }
		grep { ref($_) eq 'HASH' } @{$e->{'meta'} || [ ]};
	push(@erows, [ &html_escape($e->{'timestamp'} // ''),
		       &html_escape($m{'service'} // $m{'log_type'} // ''),
		       &html_escape(join(', ', map { "$_=$m{$_}" }
			grep { !/^(ASNNumber|ASNOrg|IsInEU|IsoCode|SourceRange|datasource_type|machine|timestamp|source_ip|service|log_type)$/ }
			sort keys %m)) ]);
	}
if (@erows) {
	print &ui_hidden_start(&text('alert_events_n', scalar(@erows)), 'events', 0,
			       'alert.cgi?id='.&urlize($a->{'id'}));
	print &ui_columns_table([ $text{'alert_ev_time'}, $text{'alert_ev_service'},
				  $text{'alert_ev_meta'} ], 100, \@erows,
				undef, 0, undef, undef, 1);
	print &ui_hidden_end('events');
	}

# Delete this alert
if (&can_edit()) {
	print &ui_form_start('alert_delete.cgi', 'post').
	      &ui_hidden('id', $a->{'id'}).
	      &ui_action_button($text{'alert_delete'}, 'danger',
		{ 'type' => 'submit', 'icon' => 'trash',
		  'attrs' => { 'data-ui-confirm' => $text{'alert_delete_confirm'},
			       'data-ui-confirm-state' => 'danger' } }).
	      &ui_form_end();
	}

print &ban_dialog('alert.cgi?id='.$a->{'id'});
print &allow_dialog('alert.cgi?id='.$a->{'id'});
&page_footer('alerts.cgi', $text{'alerts_return'});
