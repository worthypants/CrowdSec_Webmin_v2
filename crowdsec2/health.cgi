#!/usr/bin/perl
# health.cgi
# Stack health : the checks of the online console, plus the services, API
# connections, data sources, parsers, scenarios and hub updates

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

&page_header('health');
my @checks = &health_checks();
my $passed = grep { $_->{'ok'} } @checks;
my $score = @checks ? int($passed * 100 / @checks) : 0;

my @items = map {
	{ 'title' => $text{'check_'.$_->{'id'}},
	  'desc' => $_->{'ok'} ? undef : $text{'check_'.$_->{'id'}.'_fix'},
	  'meta' => $_->{'detail'},
	  'icon' => $_->{'ok'} ? 'check-circle' : 'x-circle',
	  'state' => $_->{'ok'} ? 'success' : 'danger' } } @checks;
print &ui_grid([
	&ui_card({
		'title' => $text{'health_score'},
		'body' => &ui_stack([
			&ui_progress($score, { 'ring' => 1, 'size' => 96,
					       'thresholds' => [ 70, 90 ] }),
			&ui_badge($score == 100 ? $text{'health_perfect'} :
				  &text('health_failed_n', @checks - $passed),
				  $score == 100 ? 'success' : 'warning'),
			&ui_note($text{'health_note'}),
			], { 'gap' => '10px' }),
		}),
	&ui_card({ 'title' => $text{'health_checks'}, 'flush' => 1,
		   'body' => &ui_list(\@items, { 'flush' => 1 }) }),
	], { 'template' => 'minmax(220px, 1fr) minmax(0, 3fr)' });

# Services and API connections
my @svc = map {
	my $st = &service_status($_);
	{ 'title' => $_, 'icon' => 'server',
	  'state' => $st eq 'active' ? 'success' : 'danger',
	  'badge' => [ $text{'svc_'.$st} || $st, $st eq 'active' ? 'success' : 'danger' ],
	  'meta' => &text('health_boot', &service_enabled($_)) } } &list_services();
my @apis;
foreach my $api ('lapi', 'capi') {
	my ($out, $ok) = &api_status($api);
	push(@apis, { 'title' => $text{'index_'.$api}, 'icon' => 'globe',
		      'state' => $ok ? 'success' : 'danger',
		      'badge' => [ $ok ? $text{'ok'} : $text{'failed'},
				   $ok ? 'success' : 'danger' ],
		      'desc' => (grep { /\S/ } split(/\n/, $out))[-1] });
	}
my $hub = &get_hub();
my @updates;
foreach my $t (keys %$hub) {
	foreach my $i (@{$hub->{$t} || [ ]}) {
		my @f = &hub_item_flags($i);
		push(@updates, $i->{'name'}) if (grep { /update-available|tainted/ } @f);
		}
	}
push(@apis, { 'title' => $text{'health_hub'}, 'icon' => 'archive',
	      'state' => @updates ? 'warning' : 'success',
	      'badge' => [ @updates ? &text('health_updates', scalar(@updates)) :
				      $text{'health_uptodate'},
			   @updates ? 'warning' : 'success' ],
	      'href' => 'hub.cgi?status=update',
	      'desc' => @updates ? join(', ', @updates[0 .. ($#updates > 4 ? 4 : $#updates)]) : undef });
print &ui_grid([
	&ui_card({ 'title' => $text{'index_services'}, 'flush' => 1,
		   'body' => &ui_list(\@svc, { 'flush' => 1 }) }),
	&ui_card({ 'title' => $text{'health_apis'}, 'flush' => 1,
		   'body' => &ui_list(\@apis, { 'flush' => 1 }) }),
	]);

# Data sources : lines read, parsed and not parsed since the engine started
my $m = &get_metrics();
my $acq = ref($m->{'acquisition'}) eq 'HASH' ? $m->{'acquisition'} : { };
my @arows;
foreach my $src (sort keys %$acq) {
	my $a = $acq->{$src};
	my $reads = $a->{'reads'} || 0;
	my $parsed = $a->{'parsed'} || 0;
	my $state = !$reads ? 'danger' : !$parsed ? 'warning' : 'success';
	push(@arows, [ &ui_code(&datasource_label($src)),
		       &fmt_num($reads), &fmt_num($parsed),
		       &fmt_num($a->{'unparsed'} || 0),
		       &fmt_num($a->{'pour'} || 0),
		       &fmt_num($a->{'whitelisted'} || 0),
		       &ui_progress($parsed, { 'max' => $reads || 1, 'inline' => 1,
					       'state' => $state }) ]);
	}
print &ui_card({
	'title' => $text{'health_sources'},
	'desc' => $text{'health_sources_desc'},
	'body' => @arows ? &ui_columns_table([ $text{'health_col_source'},
			$text{'health_col_read'}, $text{'health_col_parsed'},
			$text{'health_col_unparsed'}, $text{'health_col_poured'},
			$text{'health_col_wl'}, $text{'health_col_rate'} ],
			100, \@arows, undef, 0, undef, undef, 1) :
		&ui_empty_state({ 'title' => $text{'health_nosources'} }),
	});

# Parsers and scenarios, collapsed by default
my $parsers = ref($m->{'parsers'}) eq 'HASH' ? $m->{'parsers'} : { };
my @prows = map { [ &html_escape($_), &fmt_num($parsers->{$_}->{'hits'} || 0),
		    &fmt_num($parsers->{$_}->{'parsed'} || 0),
		    &fmt_num($parsers->{$_}->{'unparsed'} || 0) ] }
		grep { !/^child-/ } sort keys %$parsers;
print &ui_hidden_start($text{'health_parsers'}, 'parsers', 0, 'health.cgi');
print &ui_columns_table([ $text{'health_col_parser'}, $text{'health_col_hits'},
			  $text{'health_col_parsed'}, $text{'health_col_unparsed'} ],
			100, \@prows, undef, 0, undef, $text{'health_noparsers'}, 1);
print &ui_hidden_end('parsers');

my $scen = ref($m->{'scenarios'}) eq 'HASH' ? $m->{'scenarios'} : { };
my @srows = map { my $s = $scen->{$_};
	[ &ui_tag('a', &html_escape($_),
		  { 'href' => 'hub_item.cgi?type=scenarios&name='.&urlize($_) }),
	  &fmt_num($s->{'curr_count'} || 0), &fmt_num($s->{'pour'} || 0),
	  &fmt_num($s->{'overflow'} || 0), &fmt_num($s->{'underflow'} || 0),
	  &fmt_num($s->{'instantiation'} || 0) ] }
	sort { ($scen->{$b}->{'overflow'} || 0) <=> ($scen->{$a}->{'overflow'} || 0) }
	keys %$scen;
print &ui_hidden_start($text{'health_scenarios'}, 'scenarios', 0, 'health.cgi');
print &ui_columns_table([ $text{'health_col_scenario'}, $text{'health_col_current'},
			  $text{'health_col_poured'}, $text{'health_col_overflow'},
			  $text{'health_col_expired'}, $text{'health_col_inst'} ],
			100, \@srows, undef, 0, undef, $text{'health_noscen'}, 1);
print &ui_hidden_end('scenarios');

my $wl = ref($m->{'whitelists'}) eq 'HASH' ? $m->{'whitelists'} : { };
my @wrows;
foreach my $p (sort keys %$wl) {
	foreach my $r (sort keys %{$wl->{$p}}) {
		push(@wrows, [ &html_escape($p), &html_escape($r),
			       &fmt_num($wl->{$p}->{$r}->{'hits'} || 0),
			       &fmt_num($wl->{$p}->{$r}->{'whitelisted'} || 0) ]);
		}
	}
print &ui_hidden_start($text{'health_whitelists'}, 'whitelists', 0, 'health.cgi');
print &ui_columns_table([ $text{'health_col_parser'}, $text{'health_col_reason'},
			  $text{'health_col_hits'}, $text{'health_col_wl'} ],
			100, \@wrows, undef, 0, undef, $text{'health_nowl'}, 1);
print &ui_hidden_end('whitelists');

my $lapi = ref($m->{'lapi'}) eq 'HASH' ? $m->{'lapi'} : { };
my @lrows;
foreach my $route (sort keys %$lapi) {
	push(@lrows, [ &ui_code($route), &html_escape(join(', ',
		map { "$_ $lapi->{$route}->{$_}" } sort keys %{$lapi->{$route}})) ]);
	}
print &ui_hidden_start($text{'health_lapi'}, 'lapi', 0, 'health.cgi');
print &ui_columns_table([ $text{'health_col_route'}, $text{'health_col_calls'} ],
			100, \@lrows, undef, 0, undef, $text{'health_nolapi'});
print &ui_hidden_end('lapi');
&page_footer();
