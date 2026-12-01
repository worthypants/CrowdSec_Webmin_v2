#!/usr/bin/perl
# index.cgi
# Overview of the local Security Engine : health, alerts, log processors,
# remediation components, blocklists, scenarios and services

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

if (!&cscli_installed()) {
	&ui_print_header(undef, $text{'index_title'}, '', undef, 1, 1);
	print &ui_page_start();
	print &ui_empty_state({
		'icon' => 'warning',
		'title' => $text{'index_nocscli'},
		'desc' => &text('index_nocscli_desc', $config{'cscli_path'}),
		'actions' => &ui_link_button('../config.cgi?crowdsec2',
					     $text{'index_config'}),
		});
	print &ui_page_end();
	&ui_print_footer('/', $text{'index'});
	exit;
	}

my $machines = &get_machines();
my $bouncers = &get_bouncers();
my $metrics = &get_metrics();
my $range = $in{'range'} && $in{'range'} eq '30d' ? '30d' : '7d';
my $span = $range eq '30d' ? 30 * 86400 : 7 * 86400;
my $alerts = &filter_alerts(&get_alerts({ 'since' => $span }), { },
			    $config{'exclude_test'});
my $now = time();
my $n24 = grep { $_->{'start'} >= $now - 86400 } @$alerts;
my $prev24 = grep { $_->{'start'} < $now - 86400 &&
		    $_->{'start'} >= $now - 2 * 86400 } @$alerts;

&page_header('index');

# Health score and headline numbers
my @checks = &health_checks();
my @applicable = grep { defined($_->{'ok'}) } @checks;
my $passed = grep { $_->{'ok'} } @applicable;
my $score = @applicable ? int($passed * 100 / @applicable) : 0;
my $hub = &get_hub();
my $scen_metrics = ref($metrics->{'scenarios'}) eq 'HASH' ?
		   $metrics->{'scenarios'} : { };
my @scenarios = @{$hub->{'scenarios'} || [ ]};
my $active_scen = grep { ($scen_metrics->{$_->{'name'}}->{'pour'} || 0) > 0 }
		       @scenarios;
my $online = grep { $_->{'online'} } @$machines;
my $rc_active = grep { $_->{'active'} } @$bouncers;
my $delta = $prev24 ? int(($n24 - $prev24) * 100 / $prev24) : undef;

print &ui_grid([
	&ui_card({
		'title' => $text{'index_health'},
		'body' => &ui_cluster([
			&ui_progress($score, { 'ring' => 1, 'size' => 72,
				'thresholds' => [ 70, 90 ],
				'label' => $score == 100 ? $text{'index_healthy'} :
					   $text{'index_issues'} }),
			&ui_stack([
				&ui_badge(&text('index_checks', $passed,
						scalar(@applicable)),
					  $score == 100 ? 'success' : 'warning'),
				&ui_tag('a', &html_escape($text{'index_health_link'}),
					{ 'href' => 'health.cgi' }),
				], { 'gap' => '6px' }),
			], { 'gap' => '18px' }),
		}),
	&ui_card({
		'title' => $text{'index_summary'},
		'body' => &ui_stats([
			{ 'value' => $n24, 'label' => $text{'index_alerts24'},
			  'desc' => defined($delta) ?
				&text($delta >= 0 ? 'index_delta_up' :
				      'index_delta_down', abs($delta)) :
				$text{'index_delta_none'},
			  'href' => 'alerts.cgi?period=24h',
			  'icon' => 'warning',
			  'state' => $n24 ? 'warning' : 'success' },
			{ 'value' => $active_scen, 'label' => $text{'index_scenarios'},
			  'desc' => &text('index_of_total', scalar(@scenarios)),
			  'href' => 'hub.cgi?type=scenarios', 'icon' => 'star' },
			{ 'value' => $online, 'label' => $text{'index_lps'},
			  'desc' => &text('index_of_total', scalar(@$machines)),
			  'icon' => 'server',
			  'state' => $online == @$machines ? 'success' : 'danger' },
			{ 'value' => $rc_active, 'label' => $text{'index_rcs'},
			  'desc' => &text('index_of_total', scalar(@$bouncers)),
			  'icon' => 'shield', 'href' => 'metrics.cgi',
			  'state' => $rc_active ? 'success' : 'danger' },
			], { 'min' => '150px' }),
		}),
	], { 'template' => 'minmax(240px, 1fr) minmax(0, 3fr)' });

# Engine details and services
my $lapi_ok = (&api_status('lapi'))[1];
my $capi_ok = (&api_status('capi'))[1];
my $console = &get_console_status();
my $c = $console->{'console'} || { };
my @engine_rows = (
	[ $text{'index_version_l'}, &ui_code(&get_version() || '-') ],
	[ $text{'index_lapi'}, &ui_badge($lapi_ok ? $text{'ok'} : $text{'failed'},
					 $lapi_ok ? 'success' : 'danger') ],
	[ $text{'index_capi'}, &ui_badge($capi_ok ? $text{'ok'} : $text{'failed'},
					 $capi_ok ? 'success' : 'danger') ],
	[ $text{'index_console'},
	  $c->{'enrolled'} ? &ui_badge(&text('index_enrolled',
				$c->{'plan'} || '-'), 'info') :
			     &ui_badge($text{'index_not_enrolled'}, 'neutral') ],
	);
if (@$machines) {
	my $m = $machines->[0];
	push(@engine_rows,
		[ $text{'index_os'}, &html_escape($m->{'os'} || '-') ],
		[ $text{'index_lastpush'}, &html_escape(&fmt_ago($m->{'push'})) ]);
	}

my @svc_rows;
foreach my $svc (&list_services()) {
	my $st = &service_status($svc);
	my $state = $st eq 'active' ? 'success' :
		    $st eq 'failed' ? 'danger' : 'neutral';
	my @buttons;
	if (&can_edit('services')) {
		my $f = &ui_form_start('service.cgi', 'post').
			&ui_hidden('service', $svc);
		@buttons = (
			$st eq 'active' ?
			  ( &ui_action_button($text{'index_restart'}, 'warning',
				{ 'type' => 'submit', 'name' => 'action',
				  'value' => 'restart', 'size' => 'small',
				  'icon' => 'refresh' }),
			    &ui_action_button($text{'index_reload'}, 'neutral',
				{ 'type' => 'submit', 'name' => 'action',
				  'value' => 'reload', 'size' => 'small',
				  'icon' => '' }),
			    &ui_action_button($text{'index_stop'}, 'danger',
				{ 'type' => 'submit', 'name' => 'action',
				  'value' => 'stop', 'size' => 'small',
				  'icon' => 'stop',
				  'attrs' => { 'data-ui-confirm' =>
					&text('index_stop_confirm', $svc) } }) ) :
			  ( &ui_action_button($text{'index_start'}, 'success',
				{ 'type' => 'submit', 'name' => 'action',
				  'value' => 'start', 'size' => 'small',
				  'icon' => 'play' }) ),
			);
		push(@svc_rows, { 'title' => $svc, 'icon' => 'server',
				  'state' => $state,
				  'badge' => [ $text{'svc_'.$st} || $st, $state ],
				  'actions' => $f.&ui_cluster(\@buttons,
					{ 'gap' => '4px' }).&ui_form_end() });
		}
	else {
		push(@svc_rows, { 'title' => $svc, 'icon' => 'server',
				  'state' => $state,
				  'badge' => [ $text{'svc_'.$st} || $st, $state ] });
		}
	}

print &ui_grid([
	&ui_card({
		'title' => $text{'index_engine'},
		'desc' => @$machines ? $machines->[0]->{'id'} : undef,
		'actions' => &ui_tag('a', &html_escape($text{'index_console_link'}),
				     { 'href' => 'console.cgi' }),
		'body' => &ui_dl(\@engine_rows, { 'wide' => '40%' }),
		}),
	&ui_card({
		'title' => $text{'index_services'},
		'flush' => 1,
		'body' => @svc_rows ? &ui_list(\@svc_rows, { 'flush' => 1 }) :
			  &ui_empty_state({ 'title' => $text{'index_noservices'} }),
		}),
	]);

# Alerts over time
my $from = $now - $span;
my ($buckets, $series) = &time_buckets($alerts, $from, $now,
				       $range eq '30d' ? 30 : 28, 'scenario', 4);
print &ui_card({
	'title' => $text{'index_alerts_time'},
	'desc' => &text('index_alerts_count', scalar(@$alerts)),
	'actions' => &ui_cluster([
		map { &ui_action_button($text{'index_range_'.$_},
				$_ eq $range ? 'primary' : 'neutral',
				{ 'href' => "index.cgi?range=$_", 'size' => 'small',
				  'icon' => '' }) } ('7d', '30d') ],
		{ 'gap' => '4px' }),
	'body' => &bar_chart($buckets, $series,
			     { 'title' => $text{'index_alerts_time'} }),
	'footer' => &ui_tag('a', &html_escape($text{'index_alerts_link'}),
			    { 'href' => 'alerts.cgi?period='.
					($range eq '30d' ? '720h' : '168h') }),
	});

# Log processors and remediation components
my @lp_rows;
foreach my $m (@$machines) {
	my $ds = $m->{'datasources'};
	push(@lp_rows, {
	  'title' => $m->{'id'},
	  'desc' => &text('index_lp_desc', $m->{'ip'}, $m->{'version'},
			  &fmt_ago($m->{'heartbeat'})),
	  'icon' => 'server',
	  'state' => $m->{'online'} ? 'success' : 'danger',
	  'badge' => [ $m->{'online'} ? $text{'online'} : $text{'offline'},
		       $m->{'online'} ? 'success' : 'danger' ],
	  'tags' => [ @{$m->{'features'}},
		      map { &text('index_ds', $_, $ds->{$_}) } sort keys %$ds ],
	  'actions' => &can_edit() ? &component_delete_button(
		'machine', $m->{'id'}) : undef,
	  });
	}
my $traffic = &bouncer_traffic_by_name();
my @rc_rows = map {
	my $t = $traffic->{$_->{'name'}};
	{ 'title' => $_->{'name'},
	  'desc' => &text('index_rc_desc', $_->{'type'} || '-',
			  $_->{'version'} || '-', &fmt_ago($_->{'pull'})),
	  'icon' => 'shield',
	  'state' => $_->{'active'} ? 'success' : 'warning',
	  'badge' => [ $_->{'revoked'} ? $text{'index_revoked'} :
		       $_->{'active'} ? $text{'index_active'} :
					$text{'index_stale'},
		       $_->{'active'} ? 'success' : 'warning' ],
	  'meta' => $t ? &text('index_dropped', &fmt_bytes($t->{'bytes'}),
			       &fmt_num($t->{'packets'})) : undef,
	  'actions' => &can_edit() ? &component_delete_button(
		'bouncer', $_->{'name'}) : undef,
	} } @$bouncers;
print &ui_grid([
	&ui_card({
		'title' => $text{'index_lps_title'},
		'flush' => 1,
		'body' => @lp_rows ? &ui_list(\@lp_rows, { 'flush' => 1 }) :
			  &ui_empty_state({ 'title' => $text{'index_nolps'} }),
		}),
	&ui_card({
		'title' => $text{'index_rcs_title'},
		'flush' => 1,
		'actions' => &can_edit() ?
			&ui_dialog_button($text{'index_add_rc'}, 'add_bouncer',
					  'neutral', { 'icon' => 'plus',
						       'size' => 'small' }) : undef,
		'body' => @rc_rows ? &ui_list(\@rc_rows, { 'flush' => 1 }) :
			  &ui_empty_state({ 'title' => $text{'index_norcs'},
					    'desc' => $text{'index_norcs_desc'} }),
		}),
	]);

# Blocklists feeding this engine, from the active decisions per origin
my $by_origin = &active_decisions_by_origin();
my $btraffic = &bouncer_traffic();
my @bl_rows;
foreach my $o (sort { $by_origin->{$b} <=> $by_origin->{$a} }
		    grep { $_ eq 'CAPI' || /^lists:/ } keys %$by_origin) {
	my $t = $btraffic->{$o};
	push(@bl_rows, {
		'title' => &origin_label($o),
		'icon' => 'shield',
		'meta' => &text('index_bl_ips', &fmt_num($by_origin->{$o})),
		'desc' => $t ? &text('index_bl_dropped', &fmt_bytes($t->{'bytes'}),
				     &fmt_num($t->{'packets'})) : undef,
		'href' => 'decisions.cgi?origin='.&urlize($o =~ /^lists:/ ?
							  'lists' : $o),
		});
	}
my $bl_total = 0;
$bl_total += $by_origin->{$_} foreach (grep { $_ eq 'CAPI' || /^lists:/ }
					    keys %$by_origin);

# Installed scenarios with their activity since the engine started
my @sc_rows;
foreach my $s (sort { ($scen_metrics->{$b->{'name'}}->{'overflow'} || 0) <=>
		      ($scen_metrics->{$a->{'name'}}->{'overflow'} || 0) ||
		      $a->{'name'} cmp $b->{'name'} } @scenarios) {
	my $sm = $scen_metrics->{$s->{'name'}} || { };
	my $ov = $sm->{'overflow'} || 0;
	push(@sc_rows, {
		'title' => $s->{'name'},
		'desc' => $s->{'description'},
		'href' => 'hub_item.cgi?type=scenarios&name='.&urlize($s->{'name'}),
		'meta' => $ov ? &text('index_overflows', $ov) :
			  $sm->{'pour'} ? $text{'index_watching'} :
					  $text{'index_quiet'},
		'state' => $ov ? 'warning' : undef,
		'tags' => [ grep { $_ ne 'enabled' } &hub_item_flags($s) ],
		});
	}
print &ui_grid([
	&ui_card({
		'title' => $text{'index_blocklists'},
		'desc' => &text('index_bl_total', &fmt_num($bl_total)),
		'flush' => 1,
		'actions' => &ui_tag('a', &html_escape($text{'index_bl_manage'}),
				     { 'href' => 'console.cgi' }),
		'body' => @bl_rows ? &ui_list(\@bl_rows, { 'flush' => 1 }) :
			  &ui_empty_state({ 'title' => $text{'index_nobl'},
					    'desc' => $text{'index_nobl_desc'} }),
		}),
	&ui_card({
		'id' => 'cs_scenarios',
		'title' => &text('index_scen_title', scalar(@scenarios)),
		'flush' => 1,
		'actions' => &ui_search({ 'name' => 'scen_q', 'width' => '12em',
					  'filter' => '#cs_scenarios' }),
		'body' => @sc_rows ? &ui_list(\@sc_rows, { 'flush' => 1 }) :
			  &ui_empty_state({ 'title' => $text{'index_noscen'} }),
		}),
	], { 'template' => 'minmax(260px, 1fr) minmax(0, 2fr)' });

# Dialogs for adding a remediation component and confirming removals
if (&can_edit()) {
	print &ui_dialog({
		'id' => 'add_bouncer',
		'title' => $text{'index_add_rc'},
		'icon' => 'plus',
		'size' => 'small',
		'form' => 'component_save.cgi',
		'desc' => $text{'index_add_rc_desc'},
		'body' => &ui_hidden('action', 'add_bouncer').
			  &ui_field($text{'index_rc_name'},
				    &ui_textbox('name', '', 30, 0, 64,
						"required pattern='[\\w.\\-]+'"),
				    { 'for' => 'name' }),
		'buttons' => [ { 'label' => $text{'create'}, 'state' => 'success',
				 'icon' => 'check' } ],
		'close' => $text{'cancel'},
		});
	}

&page_footer('/', $text{'index'});

# component_delete_button(type, name)
# Returns a small form with a confirmed button removing a log processor or
# remediation component from the local API
sub component_delete_button
{
my ($type, $name) = @_;
return &ui_form_start('component_save.cgi', 'post').
       &ui_hidden('action', 'delete_'.$type).
       &ui_hidden('name', $name).
       &ui_action_button('', 'danger',
		{ 'type' => 'submit', 'icon' => 'trash', 'size' => 'small',
		  'title' => $text{'index_delete_'.$type},
		  'attrs' => { 'data-ui-confirm' =>
				&text('index_delete_'.$type.'_confirm', $name),
			       'data-ui-confirm-state' => 'danger' } }).
       &ui_form_end();
}
