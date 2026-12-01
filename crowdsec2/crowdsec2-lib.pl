=head1 crowdsec2-lib.pl

Shared functions for the CrowdSec module. Everything is read from the local
Security Engine through cscli (JSON output) and from the files under the
CrowdSec configuration directory, so no console account or API quota is
involved. Pages are built only from ui-lib.pl widgets.

=cut

use strict;
use warnings;
# The Webmin root, also when this directory is a symlink to a checkout
# elsewhere : miniserv exports it as LIBROOT
BEGIN { unshift(@INC, $ENV{'LIBROOT'}) if ($ENV{'LIBROOT'}); }
use lib '..';
use WebminCore;
use POSIX ();
use Time::Local ();

our (%config, %text, %in, %access, %gconfig, $module_name,
     $module_config_directory, $module_root_directory, $remote_user);

init_config();
%access = get_module_acl();

# Defaults for options missing from the module config, as when the module
# was installed by linking its directory rather than through the installer
my %CONFIG_DEFAULTS = (
	'cscli_path' => '/usr/bin/cscli',
	'crowdsec_dir' => '/etc/crowdsec',
	'services' => 'crowdsec crowdsec-firewall-bouncer',
	'default_period' => '24h',
	'page_size' => 30,
	'max_alerts' => 5000,
	'top_n' => 5,
	'test_ip_ranges' => '192.0.2.0/24 198.51.100.0/24 203.0.113.0/24',
	'exclude_test' => 1,
	'surge_factor' => 3,
	'surge_min' => 10,
	'heartbeat_mins' => 5,
	'pull_mins' => 10,
	'log_lines' => 200,
	);
foreach my $k (keys %CONFIG_DEFAULTS) {
	$config{$k} = $CONFIG_DEFAULTS{$k}
		if (!defined($config{$k}) || $config{$k} eq '');
	}

# Pages of the module, in navigation order : [ id, script, text key, icon ]
our @PAGES = (
	[ 'index', 'index.cgi', 'nav_overview', 'home' ],
	[ 'alerts', 'alerts.cgi', 'nav_alerts', 'warning' ],
	[ 'surges', 'surges.cgi', 'nav_surges', 'star' ],
	[ 'decisions', 'decisions.cgi', 'nav_decisions', 'shield' ],
	[ 'metrics', 'metrics.cgi', 'nav_metrics', 'download' ],
	[ 'health', 'health.cgi', 'nav_health', 'check-circle' ],
	[ 'hub', 'hub.cgi', 'nav_hub', 'archive' ],
	[ 'allowlists', 'allowlists.cgi', 'nav_allowlists', 'check-square' ],
	[ 'notifications', 'notifications.cgi', 'nav_notifications', 'bookmark' ],
	[ 'console', 'console.cgi', 'nav_console', 'globe' ],
	[ 'logs', 'logs.cgi', 'nav_logs', 'terminal' ],
	);

# Alert periods offered by the period selectors : [ value, text key, seconds ]
our @PERIODS = (
	[ '1h', 'period_1h', 3600 ],
	[ '24h', 'period_24h', 86400 ],
	[ '72h', 'period_72h', 3 * 86400 ],
	[ '168h', 'period_168h', 7 * 86400 ],
	[ '720h', 'period_720h', 30 * 86400 ],
	[ 'all', 'period_all', 0 ],
	);

# Hub item types, in the order cscli lists them
our @HUB_TYPES = ( 'collections', 'scenarios', 'parsers', 'postoverflows',
		   'contexts', 'appsec-configs', 'appsec-rules' );

my %cache;

############################################################################
# Running cscli
############################################################################

=head2 cscli_command(arg, ...)

Returns a shell command line running cscli with the given arguments, each
one quoted.

=cut
sub cscli_command
{
my @args = @_;
return join(' ', quotemeta($config{'cscli_path'}),
		 map { quotemeta($_) } @args);
}

=head2 parse_json(text)

Decodes JSON printed by cscli. Leading lines that are not JSON, such as the
"Loaded: ..." summary of cscli hub list, are skipped. Returns undef if the
text holds no JSON, and an empty array ref for a JSON null.

=cut
sub parse_json
{
my ($txt) = @_;
return undef if (!defined($txt));
return [ ] if ($txt =~ /^\s*null\s*$/);
# Skip any lines before the one that opens the JSON document
$txt =~ s/\A.*?^(?=\s*[\[\{])//ms;
return undef if ($txt !~ /^\s*[\[\{]/);
# Keep strings as raw UTF-8 bytes, as the rest of the page is printed
my $rv = eval { &convert_from_json($txt, 1) };
return $@ ? undef : $rv;
}

=head2 cscli_json(arg, ...)

Runs cscli with JSON output and returns the decoded data, or undef if cscli
failed or printed something else. Results are cached for the rest of the
request.

=cut
sub cscli_json
{
my @args = @_;
my $key = join("\0", @args);
return $cache{'json'}->{$key} if (exists($cache{'json'}->{$key}));
my $out = &backquote_command(&cscli_command(@args, '-o', 'json').
			     " 2>/dev/null </dev/null");
my $rv = &parse_json($out);
$cache{'json'}->{$key} = $rv;
return $rv;
}

=head2 cscli_text(arg, ...)

Runs cscli and returns its combined human-readable output.

=cut
sub cscli_text
{
my @args = @_;
my $out = &backquote_command(&cscli_command(@args)." 2>&1 </dev/null");
return defined($out) ? $out : '';
}

=head2 cscli_run(arg, ...)

Runs a cscli command that changes something, recording it in the Webmin
actions log. Returns the exit status and the output.

=cut
sub cscli_run
{
my @args = @_;
my $out = &backquote_logged(&cscli_command(@args)." 2>&1 </dev/null");
my $rc = $? >> 8;
%cache = ( );
return ($rc, defined($out) ? $out : '');
}

=head2 cscli_installed()

Returns 1 if the configured cscli binary can be run.

=cut
sub cscli_installed
{
return -x $config{'cscli_path'} || &has_command($config{'cscli_path'}) ? 1 : 0;
}

############################################################################
# Engine, components and metrics
############################################################################

=head2 get_version()

Returns the CrowdSec version, such as v1.8.2.

=cut
sub get_version
{
return $cache{'version'} if (defined($cache{'version'}));
my $out = &cscli_text('version');
my ($v) = $out =~ /version:\s*(v?[\d.]+)/i;
$cache{'version'} = $v || '';
return $cache{'version'};
}

=head2 get_machines()

Returns the log processors registered with the local API, each a hash ref
with keys id, ip, version, os, heartbeat, push, created, validated,
features, datasources and online.

=cut
sub get_machines
{
return $cache{'machines'} if ($cache{'machines'});
my $data = &cscli_json('machines', 'list');
my @rv;
foreach my $m (ref($data) eq 'ARRAY' ? @$data : ( )) {
	my $hb = &parse_time($m->{'last_heartbeat'});
	push(@rv, {
		'id' => $m->{'machineId'} // $m->{'machine_id'} // '',
		'ip' => $m->{'ipAddress'} // $m->{'ip_address'} // '',
		'version' => &short_version($m->{'version'}),
		'os' => $m->{'os'} // '',
		'heartbeat' => $hb,
		'push' => &parse_time($m->{'last_push'}),
		'created' => &parse_time($m->{'created_at'}),
		'validated' => $m->{'isValidated'} ? 1 : 0,
		'auth' => $m->{'auth_type'} // '',
		'features' => ref($m->{'features'}) eq 'ARRAY' ?
				$m->{'features'} : [ ],
		'datasources' => ref($m->{'datasources'}) eq 'HASH' ?
				$m->{'datasources'} : { },
		'online' => $hb && time() - $hb <
			    $config{'heartbeat_mins'} * 60 ? 1 : 0,
		});
	}
$cache{'machines'} = \@rv;
return \@rv;
}

=head2 get_bouncers()

Returns the remediation components, each a hash ref with keys name, type,
version, ip, os, pull, created, revoked, auth and active.

=cut
sub get_bouncers
{
return $cache{'bouncers'} if ($cache{'bouncers'});
my $data = &cscli_json('bouncers', 'list');
my @rv;
foreach my $b (ref($data) eq 'ARRAY' ? @$data : ( )) {
	my $pull = &parse_time($b->{'last_pull'});
	push(@rv, {
		'name' => $b->{'name'} // '',
		'type' => $b->{'type'} // '',
		'version' => &short_version($b->{'version'}),
		'ip' => $b->{'ip_address'} // '',
		'os' => $b->{'os'} // '',
		'pull' => $pull,
		'created' => &parse_time($b->{'created_at'}),
		'revoked' => $b->{'revoked'} ? 1 : 0,
		'auth' => $b->{'auth_type'} // '',
		'active' => !$b->{'revoked'} && $pull &&
			    time() - $pull < $config{'pull_mins'} * 60 ? 1 : 0,
		});
	}
$cache{'bouncers'} = \@rv;
return \@rv;
}

=head2 get_metrics()

Returns the decoded output of cscli metrics, a hash ref keyed by section :
acquisition, alerts, bouncers, decisions, lapi, parsers, scenarios,
whitelists and so on. The counters run from the last start of the service
that reports them.

=cut
sub get_metrics
{
return $cache{'metrics'} if ($cache{'metrics'});
my $data = &cscli_json('metrics');
$cache{'metrics'} = ref($data) eq 'HASH' ? $data : { };
return $cache{'metrics'};
}

=head2 bouncer_traffic()

Returns the bouncer traffic counters summed over all bouncers, as a hash ref
of origin to { bytes, packets, ips }. The empty origin holds the processed
traffic; every other origin holds dropped traffic and active decisions.

=cut
sub bouncer_traffic
{
my $m = &get_metrics();
my %rv;
my $b = ref($m->{'bouncers'}) eq 'HASH' ? $m->{'bouncers'} : { };
foreach my $name (keys %$b) {
	next if (ref($b->{$name}) ne 'HASH');
	foreach my $origin (keys %{$b->{$name}}) {
		my $o = $b->{$name}->{$origin};
		next if (ref($o) ne 'HASH');
		my $src = $origin eq '' ? $o->{'processed'} : $o->{'dropped'};
		$rv{$origin} ||= { 'bytes' => 0, 'packets' => 0, 'ips' => 0 };
		if (ref($src) eq 'HASH') {
			$rv{$origin}->{'bytes'} += $src->{'byte'} || 0;
			$rv{$origin}->{'packets'} += $src->{'packet'} || 0;
			}
		if (ref($o->{'active_decisions'}) eq 'HASH') {
			$rv{$origin}->{'ips'} += $_ || 0
				foreach (values %{$o->{'active_decisions'}});
			}
		}
	}
return \%rv;
}

=head2 bouncer_traffic_by_name()

Returns the dropped bytes and packets of each bouncer, as a hash ref of
bouncer name to { bytes, packets }.

=cut
sub bouncer_traffic_by_name
{
my $m = &get_metrics();
my %rv;
my $b = ref($m->{'bouncers'}) eq 'HASH' ? $m->{'bouncers'} : { };
foreach my $name (keys %$b) {
	next if (ref($b->{$name}) ne 'HASH');
	$rv{$name} = { 'bytes' => 0, 'packets' => 0 };
	foreach my $origin (keys %{$b->{$name}}) {
		next if ($origin eq '');
		my $d = $b->{$name}->{$origin}->{'dropped'};
		next if (ref($d) ne 'HASH');
		$rv{$name}->{'bytes'} += $d->{'byte'} || 0;
		$rv{$name}->{'packets'} += $d->{'packet'} || 0;
		}
	}
return \%rv;
}

=head2 active_decisions_by_origin()

Returns the number of active decisions per origin (crowdsec, cscli, CAPI,
lists:<name> ...), from the decisions section of cscli metrics.

=cut
sub active_decisions_by_origin
{
my $m = &get_metrics();
my %rv;
my $d = ref($m->{'decisions'}) eq 'HASH' ? $m->{'decisions'} : { };
foreach my $reason (keys %$d) {
	next if (ref($d->{$reason}) ne 'HASH');
	foreach my $origin (keys %{$d->{$reason}}) {
		my $n = &sum_values($d->{$reason}->{$origin});
		# Blocklist subscriptions are reported with origin "lists" and
		# the list name as the reason
		my $key = $origin eq 'lists' ? 'lists:'.$reason : $origin;
		$rv{$key} += $n;
		}
	}
return \%rv;
}

=head2 active_decisions_by_reason()

Returns the active decisions per reason (a behavior such as ssh:bruteforce
for the community blocklist, or a scenario name for local decisions), as a
hash ref of reason to { origin => count }.

=cut
sub active_decisions_by_reason
{
my $m = &get_metrics();
my %rv;
my $d = ref($m->{'decisions'}) eq 'HASH' ? $m->{'decisions'} : { };
foreach my $reason (keys %$d) {
	next if (ref($d->{$reason}) ne 'HASH');
	foreach my $origin (keys %{$d->{$reason}}) {
		my $n = &sum_values($d->{$reason}->{$origin});
		$rv{$reason}->{$origin} += $n if ($n);
		}
	}
return \%rv;
}

# sum_values(value)
# Adds up a number, or all numbers in a hash
sub sum_values
{
my ($v) = @_;
return $v || 0 if (ref($v) ne 'HASH');
my $n = 0;
$n += &sum_values($_) foreach (values %$v);
return $n;
}

=head2 get_console_status()

Returns the console enrollment status and sharing options, as printed by
cscli console status.

=cut
sub get_console_status
{
my $data = &cscli_json('console', 'status');
return ref($data) eq 'HASH' ? $data : { };
}

=head2 api_status(lapi|capi)

Returns the human output of cscli lapi status or cscli capi status, and 1
if it reports a working connection.

=cut
sub api_status
{
my ($api) = @_;
my $key = 'status_'.$api;
if (!$cache{$key}) {
	my $out = &cscli_text($api, 'status');
	$out =~ s/\e\[[\d;]*m//g;
	$cache{$key} = [ $out, $out =~ /successfully interact/i ? 1 : 0 ];
	}
return @{$cache{$key}};
}

=head2 lapi_url()

Returns the URL on which the local API listens, from config.yaml.

=cut
sub lapi_url
{
my $data = &read_file_contents($config{'crowdsec_dir'}.'/config.yaml') // '';
my ($listen) = $data =~ /^\s*listen_uri:\s*["']?([\w.:\[\]\-]+)/m;
return 'http://'.($listen || '127.0.0.1:8080').'/';
}

############################################################################
# Services
############################################################################

=head2 list_services()

Returns the systemd services to show and control : those in the module
config, plus any other crowdsec bouncer unit that is installed.

=cut
sub list_services
{
my @rv = grep { /^[\w.@-]+$/ } split(/\s+/, $config{'services'});
my $out = &backquote_command(
	"systemctl list-unit-files --type=service --no-legend 2>/dev/null");
foreach my $l (split(/\n/, $out || '')) {
	my ($u) = $l =~ /^(crowdsec[\w.@-]*bouncer[\w.@-]*)\.service\s/;
	push(@rv, $u) if ($u && &indexof($u, @rv) < 0);
	}
return @rv;
}

=head2 service_status(name)

Returns the systemd state of a service, such as active or inactive.

=cut
sub service_status
{
my ($svc) = @_;
my $out = &backquote_command("systemctl is-active ".quotemeta($svc).
			     " 2>/dev/null");
$out =~ s/\s+//g if (defined($out));
return $out || 'unknown';
}

=head2 service_enabled(name)

Returns the systemd boot state of a service, such as enabled or disabled.

=cut
sub service_enabled
{
my ($svc) = @_;
my $out = &backquote_command("systemctl is-enabled ".quotemeta($svc).
			     " 2>/dev/null");
$out =~ s/\s+//g if (defined($out));
return $out || 'unknown';
}

############################################################################
# Alerts
############################################################################

=head2 get_alerts(&options)

Returns local alerts, newest first, as normalized hash refs (see
normalize_alert). Options are since and until (seconds before now), all
(include Central API pulls) and ip or range to restrict the source.

=cut
sub get_alerts
{
my ($opts) = @_;
$opts ||= { };
my @args = ( 'alerts', 'list', '--limit', int($config{'max_alerts'}) || 0 );
push(@args, '--since', int($opts->{'since'}).'s') if ($opts->{'since'});
push(@args, '--until', int($opts->{'until'}).'s') if ($opts->{'until'});
push(@args, '-a') if ($opts->{'all'});
push(@args, '--ip', $opts->{'ip'}) if ($opts->{'ip'});
push(@args, '--range', $opts->{'range'}) if ($opts->{'range'});
my $data = &cscli_json(@args);
my @rv = map { &normalize_alert($_) }
	     grep { ref($_) eq 'HASH' } (ref($data) eq 'ARRAY' ? @$data : ( ));
@rv = sort { $b->{'start'} <=> $a->{'start'} } @rv;
return \@rv;
}

=head2 get_alert(id)

Returns one alert with all its events, or undef.

=cut
sub get_alert
{
my ($id) = @_;
return undef if ($id !~ /^\d+$/);
my $data = &cscli_json('alerts', 'inspect', $id, '-d');
return ref($data) eq 'HASH' ? &normalize_alert($data) : undef;
}

=head2 normalize_alert(&alert)

Converts a cscli alert into a flat hash ref with keys id, uuid, scenario,
message, kind, origin, start, stop, created, scope, value, ip, range,
as_name, as_number, country, lat, lon, events_count, events, decisions,
meta (key to list of distinct values), machine, simulated and remediation.

=cut
sub normalize_alert
{
my ($a) = @_;
my $src = ref($a->{'source'}) eq 'HASH' ? $a->{'source'} : { };
my @decisions = ref($a->{'decisions'}) eq 'ARRAY' ?
		grep { ref($_) eq 'HASH' } @{$a->{'decisions'}} : ( );
my @events = ref($a->{'events'}) eq 'ARRAY' ?
	     grep { ref($_) eq 'HASH' } @{$a->{'events'}} : ( );
my (%meta, %seen);
foreach my $e (@events) {
	foreach my $m (ref($e->{'meta'}) eq 'ARRAY' ? @{$e->{'meta'}} : ( )) {
		next if (ref($m) ne 'HASH' || !defined($m->{'key'}));
		my $v = $m->{'value'} // '';
		next if ($seen{$m->{'key'}}->{$v}++);
		push(@{$meta{$m->{'key'}}}, $v);
		}
	}
my $origin = @decisions ? $decisions[0]->{'origin'} // '' : '';
my $start = &parse_time($a->{'start_at'}) || &parse_time($a->{'created_at'});
return {
	'id' => $a->{'id'} // '',
	'uuid' => $a->{'uuid'} // '',
	'scenario' => $a->{'scenario'} // '',
	'message' => $a->{'message'} // '',
	'kind' => $a->{'kind'} // '',
	'origin' => $origin || $a->{'kind'} || '',
	'start' => $start || 0,
	'stop' => &parse_time($a->{'stop_at'}) || $start || 0,
	'created' => &parse_time($a->{'created_at'}) || 0,
	'scope' => $src->{'scope'} // '',
	'value' => $src->{'value'} // $src->{'ip'} // '',
	'ip' => $src->{'ip'} // '',
	'range' => $src->{'range'} // '',
	'as_name' => $src->{'as_name'} // '',
	'as_number' => $src->{'as_number'} // '',
	'country' => uc($src->{'cn'} // ''),
	'lat' => $src->{'latitude'},
	'lon' => $src->{'longitude'},
	'events_count' => $a->{'events_count'} // scalar(@events),
	'events' => \@events,
	'decisions' => \@decisions,
	'meta' => \%meta,
	'machine' => $a->{'machine_id'} // '',
	'simulated' => $a->{'simulated'} ? 1 : 0,
	'remediation' => $a->{'remediation'} ? 1 : 0,
	'capacity' => $a->{'capacity'},
	'leakspeed' => $a->{'leakspeed'} // '',
	};
}

=head2 alert_values(&alert, dimension)

Returns the values of an alert for a breakdown or filter dimension : ip,
range, country, as, scenario, behavior, mitre, origin, scope, service,
machine, datasource, target_user or decision.

=cut
sub alert_values
{
my ($a, $dim) = @_;
if ($dim eq 'ip') {
	return ( $a->{'scope'} =~ /^ip$/i ? $a->{'value'} : $a->{'ip'} ||
		 $a->{'value'} );
	}
elsif ($dim eq 'range') {
	return ( $a->{'scope'} =~ /^range$/i ? $a->{'value'} :
		 &ip_to_24($a->{'ip'} || $a->{'value'}) );
	}
elsif ($dim eq 'country') {
	return ( $a->{'country'} || '-' );
	}
elsif ($dim eq 'as') {
	return ( $a->{'as_name'} || $a->{'as_number'} || '-' );
	}
elsif ($dim eq 'scenario') {
	return ( $a->{'scenario'} );
	}
elsif ($dim eq 'behavior') {
	my $i = &scenario_info($a->{'scenario'});
	return ( $i->{'behavior'} || '-' );
	}
elsif ($dim eq 'mitre') {
	my $i = &scenario_info($a->{'scenario'});
	return @{$i->{'mitre'}} ? @{$i->{'mitre'}} : ( '-' );
	}
elsif ($dim eq 'origin') {
	return ( $a->{'origin'} || '-' );
	}
elsif ($dim eq 'scope') {
	return ( $a->{'scope'} || '-' );
	}
elsif ($dim eq 'machine') {
	return ( $a->{'machine'} || '-' );
	}
elsif ($dim eq 'decision') {
	my @t = map { $_->{'type'} } @{$a->{'decisions'}};
	return @t ? &unique(@t) : ( '-' );
	}
elsif ($dim eq 'service' || $dim eq 'datasource' || $dim eq 'target_user') {
	my $key = $dim eq 'datasource' ? 'datasource_path' : $dim;
	my $v = $a->{'meta'}->{$key};
	return $v && @$v ? @$v : ( '-' );
	}
return ( '-' );
}

# The breakdown and filter dimensions, in display order
our @DIMENSIONS = ( 'ip', 'range', 'country', 'as', 'scenario', 'behavior',
		    'mitre', 'service', 'origin', 'scope', 'decision',
		    'machine', 'datasource', 'target_user' );

=head2 filter_alerts(&alerts, &filters, exclude-test)

Returns the alerts matching every filter. Filters is a hash ref of
dimension to value; a value starting with ! excludes it instead. The ip
filter also accepts a CIDR range or a partial address.

=cut
sub filter_alerts
{
my ($alerts, $filters, $notest) = @_;
my @test = $notest ? &test_ranges() : ( );
my @rv;
ALERT: foreach my $a (@$alerts) {
	if (@test) {
		my $ip = $a->{'ip'} || $a->{'value'};
		next ALERT if (&ip_in_cidrs($ip, @test));
		my ($net) = ($a->{'value'} || '') =~ /^([\d.]+)\/\d+$/;
		next ALERT if ($net && &ip_in_cidrs($net, @test));
		}
	foreach my $dim (keys %$filters) {
		my $want = $filters->{$dim};
		next if (!defined($want) || $want eq '');
		my $neg = $want =~ s/^!//;
		my $match;
		if ($dim eq 'ip') {
			my @v = ( $a->{'ip'}, $a->{'value'} );
			if ($want =~ /^[\d.]+\/\d+$/) {
				$match = &ip_in_cidrs($a->{'ip'} || $a->{'value'},
						      $want);
				}
			else {
				$match = grep { defined($_) &&
						index($_, $want) >= 0 } @v;
				}
			}
		else {
			$match = grep { $_ eq $want } &alert_values($a, $dim);
			}
		next ALERT if ($neg ? $match : !$match);
		}
	push(@rv, $a);
	}
return \@rv;
}

=head2 count_values(&alerts, dimension)

Returns a hash ref of each value of a dimension to its number of alerts.

=cut
sub count_values
{
my ($alerts, $dim) = @_;
my %c;
foreach my $a (@$alerts) {
	$c{$_}++ foreach (&alert_values($a, $dim));
	}
return \%c;
}

=head2 top_values(&counts, n)

Returns the n most frequent values of a count_values result, as a list of
[ value, count ] array refs.

=cut
sub top_values
{
my ($c, $n) = @_;
my @k = sort { $c->{$b} <=> $c->{$a} || $a cmp $b } keys %$c;
@k = @k[0 .. $n - 1] if ($n && @k > $n);
return map { [ $_, $c->{$_} ] } @k;
}

=head2 page_slice(&list, page, size)

Returns the items of one page of a list, and the number of pages, with the
page number brought into range.

=cut
sub page_slice
{
my ($list, $page, $size) = @_;
$size ||= 30;
my $pages = int((@$list + $size - 1) / $size) || 1;
$page = 1 if (!$page || $page !~ /^\d+$/ || $page < 1);
$page = $pages if ($page > $pages);
my $first = ($page - 1) * $size;
my $last = $first + $size - 1;
$last = $#$list if ($last > $#$list);
return ( [ $first <= $last ? @$list[$first .. $last] : ( ) ], $pages, $page );
}

=head2 group_alerts_by_source(&alerts)

Groups alerts by their source value, newest group first. Each group is a
hash ref with keys value, alerts, first, last, scenarios (name to count),
decisions, and the source details of its newest alert.

=cut
sub group_alerts_by_source
{
my ($alerts) = @_;
my (%g, @order);
foreach my $a (@$alerts) {
	my $k = $a->{'value'} || $a->{'ip'} || '-';
	if (!$g{$k}) {
		$g{$k} = { 'value' => $k, 'alerts' => [ ], 'first' => $a->{'start'},
			   'last' => $a->{'start'}, 'scenarios' => { },
			   'decisions' => 0, 'sample' => $a };
		push(@order, $k);
		}
	my $grp = $g{$k};
	push(@{$grp->{'alerts'}}, $a);
	$grp->{'first'} = $a->{'start'} if ($a->{'start'} < $grp->{'first'});
	$grp->{'last'} = $a->{'start'} if ($a->{'start'} > $grp->{'last'});
	$grp->{'scenarios'}->{$a->{'scenario'}}++;
	$grp->{'decisions'} += scalar(@{$a->{'decisions'}});
	}
return [ map { $g{$_} } @order ];
}

=head2 scenario_info(name)

Returns the labels of an installed scenario read from its file : behavior,
label, service, confidence, spoofable, remediation, description and mitre
(a list of ATT&CK technique IDs).

=cut
sub scenario_info
{
my ($name) = @_;
$name //= '';
if (!$cache{'scenarios'}) {
	my %s;
	my $hub = &get_hub();
	foreach my $item (@{$hub->{'scenarios'} || [ ]}) {
		my $file = $item->{'local_path'};
		my $info = { 'description' => $item->{'description'} // '',
			     'mitre' => [ ] };
		if ($file && -r $file && -s $file < 1024 * 1024) {
			my $all = &read_file_contents($file) // '';
			# A file can define several scenarios : use the document
			# with this name, or else the first one
			my @docs = split(/^---\s*$/m, $all);
			my ($data) = grep { /^name:\s*["']?\Q$item->{'name'}\E["']?\s*$/m } @docs;
			$data //= $docs[0] // '';
			foreach my $k ('behavior', 'label', 'service',
				       'confidence', 'spoofable', 'remediation') {
				if ($data =~ /^\s+$k:\s*["']?([^"'\n#]+?)["']?\s*$/m) {
					$info->{$k} = $1;
					}
				}
			my %t;
			$t{uc($1)}++ while ($data =~ /attack\.(t\d{4}(?:\.\d{3})?)/gi);
			$info->{'mitre'} = [ sort keys %t ];
			}
		$s{$item->{'name'}} = $info;
		}
	$cache{'scenarios'} = \%s;
	}
return $cache{'scenarios'}->{$name} || { 'mitre' => [ ] };
}

############################################################################
# Decisions
############################################################################

=head2 get_decisions(&options)

Returns active decisions as flat hash refs with keys id, type, origin,
scope, value, scenario, duration, expires (epoch), simulated, plus the
source details of the alert they came from. Options are all (include
Central API and blocklist decisions, which can be many), ip and range.

=cut
sub get_decisions
{
my ($opts) = @_;
$opts ||= { };
my @args = ( 'decisions', 'list', '--limit', 0 );
push(@args, '-a') if ($opts->{'all'});
push(@args, '--ip', $opts->{'ip'}) if ($opts->{'ip'});
push(@args, '--range', $opts->{'range'}) if ($opts->{'range'});
my $data = &cscli_json(@args);
my @rv;
foreach my $a (ref($data) eq 'ARRAY' ? @$data : ( )) {
	next if (ref($a) ne 'HASH');
	my $al = &normalize_alert($a);
	foreach my $d (@{$al->{'decisions'}}) {
		my $secs = &parse_duration($d->{'duration'});
		push(@rv, {
			'id' => $d->{'id'} // '',
			'type' => $d->{'type'} // '',
			'origin' => $d->{'origin'} // '',
			'scope' => $d->{'scope'} // '',
			'value' => $d->{'value'} // '',
			'scenario' => $d->{'scenario'} // $al->{'scenario'},
			'duration' => $d->{'duration'} // '',
			'expires' => defined($secs) ? time() + $secs : 0,
			'simulated' => $d->{'simulated'} ? 1 : 0,
			'alert' => $al->{'id'},
			'created' => $al->{'created'},
			'as_name' => $al->{'as_name'},
			'as_number' => $al->{'as_number'},
			'country' => $al->{'country'},
			'machine' => $al->{'machine'},
			});
		}
	}
return \@rv;
}

############################################################################
# Hub
############################################################################

=head2 get_hub([all])

Returns the hub items by type, as printed by cscli hub list : a hash ref of
type to a list of items with keys name, description, status, local_version
and local_path. With all set, uninstalled items are included too.

=cut
sub get_hub
{
my ($all) = @_;
my $key = $all ? 'hub_all' : 'hub';
return $cache{$key} if ($cache{$key});
my $data = &cscli_json('hub', 'list', $all ? ( '-a' ) : ( ));
$cache{$key} = ref($data) eq 'HASH' ? $data : { };
return $cache{$key};
}

=head2 hub_item_flags(&item)

Returns the status flags of a hub item, from its comma separated status :
enabled, disabled, update-available, tainted, local and so on.

=cut
sub hub_item_flags
{
my ($item) = @_;
return grep { length } split(/\s*,\s*/, $item->{'status'} // '');
}

=head2 get_hub_index()

Returns the downloaded hub index, with the latest version and the contents
of every collection. Reading it needs root, which the module runs as.

=cut
sub get_hub_index
{
return $cache{'index'} if ($cache{'index'});
my $file = $config{'crowdsec_dir'}.'/hub/.index.json';
my $data = -r $file ? &parse_json(&read_file_contents($file)) : undef;
$cache{'index'} = ref($data) eq 'HASH' ? $data : { };
return $cache{'index'};
}

=head2 valid_hub_type(type)

Returns 1 if the given string is a hub item type.

=cut
sub valid_hub_type
{
my ($t) = @_;
return defined($t) && &indexof($t, @HUB_TYPES) >= 0 ? 1 : 0;
}

=head2 valid_hub_name(name)

Returns 1 if the given string looks like a hub item name, author/name.

=cut
sub valid_hub_name
{
my ($n) = @_;
return defined($n) && $n =~ /^[\w.\-]+\/[\w.\-]+$/ ? 1 : 0;
}

############################################################################
# Allowlists and notifications
############################################################################

=head2 get_allowlists()

Returns the centralized allowlists, each a hash ref with keys name,
description, created and items (value, description, created, expiration).

=cut
sub get_allowlists
{
my $data = &cscli_json('allowlists', 'list');
my @rv;
foreach my $l (ref($data) eq 'ARRAY' ? @$data : ( )) {
	next if (ref($l) ne 'HASH');
	my @items;
	foreach my $i (ref($l->{'items'}) eq 'ARRAY' ? @{$l->{'items'}} : ( )) {
		my $exp = &parse_time($i->{'expiration'});
		push(@items, {
			'value' => $i->{'value'} // '',
			'description' => $i->{'description'} // '',
			'created' => &parse_time($i->{'created_at'}),
			# Year 1 means the entry never expires
			'expiration' => $exp && $exp > 0 ? $exp : 0,
			});
		}
	push(@rv, { 'name' => $l->{'name'} // '',
		    'description' => $l->{'description'} // '',
		    'created' => &parse_time($l->{'created_at'}),
		    'items' => \@items });
	}
return \@rv;
}

=head2 valid_allowlist_name(name)

Returns 1 if the given string is usable as an allowlist name.

=cut
sub valid_allowlist_name
{
my ($n) = @_;
return defined($n) && $n =~ /^[\w.\-]{1,64}$/ ? 1 : 0;
}

=head2 get_notifications()

Returns the notification plugins, each a hash ref with keys name, type,
file, configured and profiles (names of profiles that use it).

=cut
sub get_notifications
{
my $data = &cscli_json('notifications', 'list');
my %files = &notification_files();
my @rv;
foreach my $name (sort keys %{ref($data) eq 'HASH' ? $data : { }}) {
	my $n = $data->{$name};
	next if (ref($n) ne 'HASH');
	my $pc = ref($n->{'plugin_config'}) eq 'HASH' ? $n->{'plugin_config'} : { };
	my $cfg = ref($pc->{'Config'}) eq 'HASH' ? $pc->{'Config'} : { };
	my @profiles = map { $_->{'Name'} }
		       grep { ref($_) eq 'HASH' }
		       (ref($n->{'associated_profiles'}) eq 'ARRAY' ?
			@{$n->{'associated_profiles'}} : ( ));
	push(@rv, { 'name' => $name,
		    'type' => $pc->{'Type'} // '',
		    'file' => $files{$name},
		    'configured' => &plugin_configured($pc->{'Type'}, $cfg),
		    'profiles' => \@profiles,
		    'group_wait' => $pc->{'GroupWait'},
		    'group_threshold' => $pc->{'GroupThreshold'} });
	}
return \@rv;
}

# plugin_configured(type, &config)
# Returns 1 if a plugin's settings no longer hold the shipped placeholders
sub plugin_configured
{
my ($type, $cfg) = @_;
$type //= '';
foreach my $v (values %$cfg) {
	next if (ref($v));
	return 0 if (defined($v) && $v =~ /^<[\w_]+>$|^X{3,}/);
	}
if ($type eq 'email') {
	return $cfg->{'smtp_host'} && $cfg->{'receiver_emails'} ? 1 : 0;
	}
if ($type eq 'file') {
	return $cfg->{'log_path'} ? 1 : 0;
	}
return 1;
}

=head2 notification_files()

Returns a hash of notification plugin name to the file that defines it, in
the notifications directory.

=cut
sub notification_files
{
my %rv;
my $dir = $config{'crowdsec_dir'}.'/notifications';
opendir(my $dh, $dir) || return %rv;
foreach my $f (sort readdir($dh)) {
	next if ($f !~ /\.ya?ml$/);
	my $data = &read_file_contents("$dir/$f") // '';
	while ($data =~ /^name:\s*["']?([\w.\-]+)/mg) {
		$rv{$1} ||= "$dir/$f";
		}
	}
closedir($dh);
return %rv;
}

=head2 get_profiles()

Returns the remediation profiles from profiles.yaml, each a hash ref with
keys name, filters, decisions (text), notifications and on_success.

=cut
sub get_profiles
{
my $file = $config{'crowdsec_dir'}.'/profiles.yaml';
my $data = &read_file_contents($file) // '';
my @rv;
foreach my $doc (split(/^---\s*$/m, $data)) {
	my ($name) = $doc =~ /^name:\s*["']?([^"'\n]+)/m;
	next if (!$name);
	my $p = { 'name' => $name, 'filters' => [ ], 'notifications' => [ ],
		  'decisions' => [ ] };
	my $sect = '';
	foreach my $l (split(/\n/, $doc)) {
		next if ($l =~ /^\s*#/);
		if ($l =~ /^(\w+):\s*(.*)$/) {
			$sect = $1;
			$p->{'on_success'} = $2 if ($sect eq 'on_success');
			$p->{'duration_expr'} = $2 if ($sect eq 'duration_expr');
			next;
			}
		if ($sect eq 'filters' && $l =~ /^\s*-\s*(.+)$/) {
			push(@{$p->{'filters'}}, $1);
			}
		elsif ($sect eq 'notifications' && $l =~ /^\s*-\s*([\w.\-]+)/) {
			push(@{$p->{'notifications'}}, $1);
			}
		elsif ($sect eq 'decisions' && $l =~ /^\s*-?\s*(type|duration|scope):\s*(\S+)/) {
			push(@{$p->{'decisions'}}, "$1=$2");
			}
		}
	push(@rv, $p);
	}
return \@rv;
}

=head2 editable_files()

Returns the configuration files that the module lets users edit : the
profiles file and every notification plugin file.

=cut
sub editable_files
{
my $dir = $config{'crowdsec_dir'};
my @rv = ( "$dir/profiles.yaml" );
if (opendir(my $dh, "$dir/notifications")) {
	push(@rv, map { "$dir/notifications/$_" }
		  sort grep { /\.ya?ml$/ } readdir($dh));
	closedir($dh);
	}
return grep { -f $_ } @rv;
}

############################################################################
# Traffic history snapshots
############################################################################

=head2 history_file()

Returns the file in which hourly copies of the bouncer counters are kept.

=cut
sub history_file
{
return "$module_config_directory/history.jsonl";
}

# The cron job that takes the snapshots
our $CRON_FILE = '/etc/cron.d/webmin-crowdsec2-snapshot';

=head2 snapshots_enabled()

Returns 1 if the hourly snapshot cron job is installed.

=cut
sub snapshots_enabled
{
return -r $CRON_FILE ? 1 : 0;
}

=head2 read_counters()

Returns the current traffic counters for a snapshot : o (origin to
{ p => packets, b => bytes }, where the empty origin is processed traffic)
and a (acquisition totals : reads, parsed, unparsed, whitelisted).

=cut
sub read_counters
{
my $t = &bouncer_traffic();
my %o = map { $_ => { 'p' => $t->{$_}->{'packets'}, 'b' => $t->{$_}->{'bytes'} } }
	    keys %$t;
my $m = &get_metrics();
my %acq = ( 'reads' => 0, 'parsed' => 0, 'unparsed' => 0, 'whitelisted' => 0 );
my $acq = ref($m->{'acquisition'}) eq 'HASH' ? $m->{'acquisition'} : { };
foreach my $src (values %$acq) {
	next if (ref($src) ne 'HASH');
	$acq{$_} += $src->{$_} || 0 foreach (keys %acq);
	}
return { 'o' => \%o, 'a' => \%acq };
}

=head2 load_history()

Returns the saved snapshots, oldest first. If this module has none yet but
the first version of the module left a history file, that one is read.

=cut
sub load_history
{
my $file = &history_file();
$file = '/etc/webmin/crowdsec/history.jsonl'
	if (!-s $file && -s '/etc/webmin/crowdsec/history.jsonl');
my @rows;
open(my $fh, '<', $file) || return [ ];
while (my $l = <$fh>) {
	my $r = &parse_json($l);
	push(@rows, $r) if (ref($r) eq 'HASH' && $r->{'ts'} &&
			    ref($r->{'o'}) eq 'HASH');
	}
close($fh);
return [ sort { $a->{'ts'} <=> $b->{'ts'} } @rows ];
}

=head2 take_snapshot([min-gap])

Appends the current counters to the history file, unless the last snapshot
is younger than min-gap seconds, and drops snapshots older than 60 days.
Returns 1 if a snapshot was written.

=cut
sub take_snapshot
{
my ($gap) = @_;
my $file = &history_file();
# The first snapshot also copies in any history of the first module version
my $rows = &load_history();
my $now = time();
return 0 if (@$rows && $gap && $now - $rows->[-1]->{'ts'} < $gap);
my $c = &read_counters();
return 0 if (!%{$c->{'o'}});
my $cutoff = $now - 60 * 86400;
my @keep = grep { $_->{'ts'} >= $cutoff } @$rows;
push(@keep, { 'ts' => $now, 'o' => $c->{'o'}, 'a' => $c->{'a'} });
&lock_file($file);
&write_file_contents($file, join('', map { &convert_to_json($_)."\n" } @keep));
&unlock_file($file);
chmod(0600, $file);
return 1;
}

=head2 history_delta(&rows, from, to)

Returns the traffic counted between two times, per origin, as a hash ref of
origin to { p, b }, and the number of seconds the snapshots cover. Counters
that go backwards mean the bouncer restarted from zero.

=cut
sub history_delta
{
my ($rows, $from, $to) = @_;
my (%sum, $first, $last, $prev);
foreach my $r (@$rows) {
	if ($r->{'ts'} <= $from) { $prev = $r; next; }
	last if ($r->{'ts'} > $to);
	if ($prev) {
		$first //= $prev->{'ts'};
		foreach my $o (keys %{$r->{'o'}}) {
			foreach my $k ('p', 'b') {
				my $cur = $r->{'o'}->{$o}->{$k} || 0;
				my $old = ($prev->{'o'}->{$o} || { })->{$k} || 0;
				$sum{$o}->{$k} += $cur >= $old ? $cur - $old : $cur;
				}
			}
		$last = $r->{'ts'};
		}
	$prev = $r;
	}
return (\%sum, $first && $last ? $last - $first : 0);
}

############################################################################
# Health checks
############################################################################

=head2 health_checks()

Runs the stack health checks and returns them as a list of hash refs with
keys id, ok (1, 0, or undef when it does not apply) and detail.

=cut
sub health_checks
{
my $machines = &get_machines();
my $bouncers = &get_bouncers();
my $m = &get_metrics();
my @rv;

# Engines online : every log processor sent a heartbeat recently
my @off = grep { !$_->{'online'} } @$machines;
push(@rv, { 'id' => 'engines_online', 'ok' => @$machines && !@off ? 1 : 0,
	    'detail' => @off ? join(', ', map { $_->{'id'} } @off) :
			       &text('health_count', scalar(@$machines)) });

# Engines sending alerts : an alert was pushed in the last 24 hours, or the
# engine has pushed something since it started
my $day = time() - 86400;
my @silent = grep { !$_->{'push'} || $_->{'push'} < $day } @$machines;
push(@rv, { 'id' => 'engines_alerts', 'ok' => @$machines && !@silent ? 1 : 0,
	    'detail' => @silent ? join(', ', map { $_->{'id'} } @silent) : '' });

# Alert volume within range : the last 24 hours against the daily average
# of the six days before
my $alerts = &get_alerts({ 'since' => 7 * 86400 });
my $n24 = grep { $_->{'start'} >= $day } @$alerts;
my $avg = (@$alerts - $n24) / 6;
my $high = $avg ? $n24 > $avg * $config{'surge_factor'} &&
		  $n24 >= $config{'surge_min'} : 0;
push(@rv, { 'id' => 'alert_volume', 'ok' => $high ? 0 : 1,
	    'detail' => &text('health_volume', $n24, sprintf("%.1f", $avg)) });

# Remediation : at least one component configured and pulling decisions
my @active = grep { $_->{'active'} } @$bouncers;
push(@rv, { 'id' => 'rc_working', 'ok' => @active ? 1 : 0,
	    'detail' => &text('health_rc', scalar(@active), scalar(@$bouncers)) });
my @stale = grep { !$_->{'active'} } @$bouncers;
push(@rv, { 'id' => 'rc_configured', 'ok' => @$bouncers && !@stale ? 1 : 0,
	    'detail' => @stale ? join(', ', map { $_->{'name'} } @stale) : '' });

# Log processors online, reading and parsing logs
push(@rv, { 'id' => 'lp_online', 'ok' => @$machines && !@off ? 1 : 0,
	    'detail' => '' });
my $acq = ref($m->{'acquisition'}) eq 'HASH' ? $m->{'acquisition'} : { };
my @noread = grep { !($acq->{$_}->{'reads'}) } keys %$acq;
push(@rv, { 'id' => 'lp_reading', 'ok' => %$acq && !@noread ? 1 : 0,
	    'detail' => join(', ', map { &datasource_label($_) } sort @noread) });
my @noparse = grep { $acq->{$_}->{'reads'} && !$acq->{$_}->{'parsed'} }
		   keys %$acq;
push(@rv, { 'id' => 'lp_parsing', 'ok' => %$acq && !@noparse ? 1 : 0,
	    'detail' => join(', ', map { &datasource_label($_) } sort @noparse) });
return @rv;
}

# datasource_label(key)
# Turns an acquisition key such as file:/var/log/secure into a path
sub datasource_label
{
my ($k) = @_;
$k =~ s/^file://;
return $k;
}

############################################################################
# Attack surges
############################################################################

=head2 find_surges(&alerts, from, to)

Splits the period into hourly buckets and returns ( &buckets, &surges ).
A bucket is a surge when it holds at least surge_min alerts and more than
surge_factor times the median of the non-empty hours. Neighbouring surge
hours are merged into one surge, a hash ref with keys start, end, alerts,
peak, baseline, machines, scenarios and sources.

=cut
sub find_surges
{
my ($alerts, $from, $to) = @_;
my $size = 3600;
$from = int($from / $size) * $size;
my $nb = int(($to - $from) / $size) + 1;
my @buckets = map { { 'start' => $from + $_ * $size, 'alerts' => [ ] } }
		  (0 .. $nb - 1);
foreach my $a (@$alerts) {
	my $i = int(($a->{'start'} - $from) / $size);
	next if ($i < 0 || $i >= $nb);
	push(@{$buckets[$i]->{'alerts'}}, $a);
	}
my @counts = sort { $a <=> $b } grep { $_ } map { scalar(@{$_->{'alerts'}}) }
				      @buckets;
my $median = @counts ? $counts[int($#counts / 2)] : 0;
my $limit = $median * $config{'surge_factor'};
$limit = $config{'surge_min'} if ($limit < $config{'surge_min'});
my (@surges, $cur);
foreach my $b (@buckets) {
	my $n = scalar(@{$b->{'alerts'}});
	$b->{'surge'} = $n >= $limit ? 1 : 0;
	if ($b->{'surge'}) {
		if (!$cur) {
			$cur = { 'start' => $b->{'start'}, 'alerts' => [ ],
				 'peak' => 0, 'baseline' => $median };
			push(@surges, $cur);
			}
		$cur->{'end'} = $b->{'start'} + $size;
		push(@{$cur->{'alerts'}}, @{$b->{'alerts'}});
		$cur->{'peak'} = $n if ($n > $cur->{'peak'});
		}
	else {
		$cur = undef;
		}
	}
foreach my $s (@surges) {
	$s->{'machines'} = &count_values($s->{'alerts'}, 'machine');
	$s->{'scenarios'} = &count_values($s->{'alerts'}, 'scenario');
	$s->{'sources'} = &count_values($s->{'alerts'}, 'ip');
	}
return (\@buckets, [ reverse @surges ]);
}

############################################################################
# Small helpers
############################################################################

=head2 parse_time(string)

Converts a timestamp printed by cscli, such as 2026-12-01T17:38:10Z,
2026-12-01T17:38:10.123+01:00 or 2026-12-01 18:38:09 +0000 UTC, into epoch
seconds. Returns 0 for an empty or zero date.

=cut
sub parse_time
{
my ($s) = @_;
return 0 if (!defined($s) || $s eq '');
my ($y, $mo, $d, $h, $mi, $se, $rest) =
	$s =~ /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?\s*(.*)$/
	or return 0;
return 0 if ($y < 1971);
my $t = eval { Time::Local::timegm($se, $mi, $h, $d, $mo - 1, $y) } || 0;
if ($rest =~ /^([+-])(\d\d):?(\d\d)/) {
	my $off = ($2 * 3600 + $3 * 60) * ($1 eq '+' ? 1 : -1);
	$t -= $off;
	}
return $t;
}

=head2 parse_duration(string)

Converts a Go duration such as 3h59m48.5s or -12m into seconds.

=cut
sub parse_duration
{
my ($s) = @_;
return undef if (!defined($s) || $s !~ /\d/);
my $neg = $s =~ s/^-//;
my $t = 0;
my %mul = ( 'h' => 3600, 'm' => 60, 's' => 1, 'ms' => 0.001,
	    'us' => 0.000001, 'ns' => 0.000000001 );
while ($s =~ /([\d.]+)(ms|us|ns|h|m|s)/g) {
	$t += $1 * $mul{$2};
	}
return int($neg ? -$t : $t);
}

=head2 valid_duration(string)

Returns 1 if the string is a duration cscli accepts, such as 4h or 2h30m.

=cut
sub valid_duration
{
my ($s) = @_;
return defined($s) && $s =~ /^(\d+(h|m|s))+$/ ? 1 : 0;
}

=head2 valid_ip(string)

Returns ip, range or undef depending on whether the string is an IPv4 or
IPv6 address, a CIDR range, or neither.

=cut
sub valid_ip
{
my ($s) = @_;
return undef if (!defined($s));
if ($s =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/) {
	return undef if (grep { $_ > 255 } ($1, $2, $3, $4));
	return defined($5) ? ($5 <= 32 ? 'range' : undef) : 'ip';
	}
if ($s =~ /^[0-9a-f:]+(?:\/(\d{1,3}))?$/i && $s =~ /:.*:/) {
	return defined($1) ? ($1 <= 128 ? 'range' : undef) : 'ip';
	}
return undef;
}

=head2 test_ranges()

Returns the CIDR ranges of test traffic from the module config.

=cut
sub test_ranges
{
my $r = $config{'test_ip_ranges'} // '';
$r =~ s/\\n|[,\t\n]/ /g;
return grep { &valid_ip($_) } split(/\s+/, $r);
}

=head2 ip_in_cidrs(ip, cidr, ...)

Returns 1 if an IPv4 address falls in any of the given ranges.

=cut
sub ip_in_cidrs
{
my ($ip, @cidrs) = @_;
return 0 if (!defined($ip) || $ip !~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
my $n = ($1 << 24) | ($2 << 16) | ($3 << 8) | $4;
foreach my $c (@cidrs) {
	my ($net, $bits) = split(/\//, $c);
	next if (!$net || $net !~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
	my $nn = ($1 << 24) | ($2 << 16) | ($3 << 8) | $4;
	$bits //= 32;
	my $mask = $bits ? (0xffffffff << (32 - $bits)) & 0xffffffff : 0;
	return 1 if (($n & $mask) == ($nn & $mask));
	}
return 0;
}

# ip_to_24(ip)
# Returns the /24 network of an IPv4 address
sub ip_to_24
{
my ($ip) = @_;
return '-' if (!$ip || $ip !~ /^(\d+\.\d+\.\d+)\.\d+$/);
return "$1.0/24";
}

# short_version(version)
# Shortens a build string like v1.8.2-rpm-pragmatic-amd64-3d36 to v1.8.2
sub short_version
{
my ($v) = @_;
return '' if (!$v);
return $v =~ /^(v?\d+(?:\.\d+)+)/ ? $1 : $v;
}

=head2 fmt_num(number)

Formats a count compactly, such as 1.2k or 3.4M.

=cut
sub fmt_num
{
my ($n) = @_;
$n ||= 0;
return sprintf("%.1fM", $n / 1e6) if ($n >= 1e6);
return sprintf("%.1fk", $n / 1e3) if ($n >= 1e4);
return "$n";
}

=head2 fmt_bytes(bytes)

Formats a byte count with a unit.

=cut
sub fmt_bytes
{
my ($b) = @_;
# Plain text : the Authentic theme's nice_size returns HTML, which the
# widgets taking text would show escaped
local $main::theme_forbid_nice_size = 1;
return &nice_size($b || 0);
}

=head2 fmt_time(epoch)

Formats a time for tables, or a dash for none.

=cut
sub fmt_time
{
my ($t, $dateonly) = @_;
return '-' if (!$t);
# Plain text, unlike make_date which the Authentic theme turns into HTML
return POSIX::strftime($dateonly ? '%Y-%m-%d' : '%Y-%m-%d %H:%M', localtime($t));
}

=head2 fmt_ago(epoch)

Returns how long ago a time was, such as "5 minutes ago".

=cut
sub fmt_ago
{
my ($t) = @_;
return $text{'never'} if (!$t);
my $d = time() - $t;
return &text('ago_future', &fmt_span(-$d)) if ($d < 0);
return $text{'ago_now'} if ($d < 60);
return &text('ago', &fmt_span($d));
}

=head2 fmt_span(seconds)

Returns a length of time in words, such as "3 hours".

=cut
sub fmt_span
{
my ($d) = @_;
return &text('span_m', int($d / 60)) if ($d < 3600);
return &text('span_h', int($d / 3600)) if ($d < 2 * 86400);
return &text('span_d', int($d / 86400));
}

=head2 flag(country-code)

Returns HTML for the flag of a two-letter country code, followed by the code.

=cut
sub flag
{
my ($cc) = @_;
return '-' if (!$cc || $cc !~ /^[A-Z]{2}$/);
my $f = join('', map { sprintf("&#x%X;", 0x1F1E6 + ord($_) - 65) }
		     split(//, $cc));
return $f.' '.$cc;
}

=head2 origin_label(origin)

Returns a readable name for a decision origin.

=cut
sub origin_label
{
my ($o) = @_;
$o //= '';
return $text{'origin_capi'} if ($o eq 'CAPI' || $o eq 'capi');
return $text{'origin_crowdsec'} if ($o eq 'crowdsec');
return $text{'origin_cscli'} if ($o eq 'cscli');
return $text{'origin_import'} if ($o eq 'cscli-import');
return $text{'origin_console'} if ($o eq 'console');
if ($o =~ /^lists:(.+)$/) {
	my $list = $1;
	return &text('origin_list', $list);
	}
return $text{'origin_processed'} if ($o eq '');
return $o;
}

=head2 behavior_label(behavior)

Turns a behavior such as pop3/imap:bruteforce into POP3/IMAP Bruteforce.

=cut
sub behavior_label
{
my ($r) = @_;
return $r if (!defined($r) || $r !~ /^([\w\/-]+):([\w-]+)$/ ||
	      $r =~ m{^[\w-]+/[\w-]+$});
my ($svc, $kind) = ($1, $2);
my %up = map { $_ => 1 } qw(http https ssh smtp pop3 imap ftp rdp sip vpn dns
			   smb ldap tcp udp);
$svc = join('/', map { $up{lc($_)} ? uc($_) : ucfirst($_) } split(/\//, $svc));
$kind =~ s/[-_]/ /g;
return $svc.' '.join(' ', map { ucfirst } split(/ /, $kind));
}

=head2 dim_label(dimension, value)

Returns the readable form of a breakdown value, as HTML.

=cut
sub dim_label
{
my ($dim, $v) = @_;
return '-' if (!defined($v) || $v eq '-' || $v eq '');
return &flag($v) if ($dim eq 'country');
return &html_escape(&behavior_label($v)) if ($dim eq 'behavior');
return &html_escape(&origin_label($v)) if ($dim eq 'origin');
return &html_escape($v);
}

############################################################################
# Page layout
############################################################################

=head2 page_header(page, [subtitle-html], [rightside-html])

Prints the Webmin header, opens the widget page area and prints the module
navigation, with the given page marked as the current one.

=cut
sub page_header
{
my ($page, $sub, $right) = @_;
my ($p) = grep { $_->[0] eq $page } @PAGES;
my $title = $p ? $text{$p->[2]} : $text{'index_title'};
my $v = &get_version();
my $subtext = $v ? &text('index_version', &html_escape($v)) : undef;
$subtext .= '<br>'.$sub if ($sub);
&ui_print_header($subtext, $title, '', undef, 1, $page eq 'index' ? 1 : 0,
		 undef, $right);
print &ui_page_start();
print &nav_bar($page);
}

=head2 page_footer([link, text, ...])

Closes the widget page area and prints the footer, returning to the module
index unless other links are given.

=cut
sub page_footer
{
my @links = @_;
print &ui_page_end();
if (@links) {
	&ui_print_footer(@links);
	}
else {
	&ui_print_footer('index.cgi', $text{'index_return'});
	}
}

=head2 nav_bar(current)

Returns the row of buttons linking to every page of the module.

=cut
sub nav_bar
{
my ($cur) = @_;
my @b = map { &ui_action_button($text{$_->[2]},
			$_->[0] eq $cur ? 'primary' : 'neutral',
			{ 'href' => $_->[1], 'icon' => $_->[3],
			  'size' => 'small' }) } @PAGES;
return &ui_cluster(\@b, { 'gap' => '6px' });
}

=head2 period_bar(script, current, &keep)

Returns a row of period buttons for a page. Keep is a hash ref of other
parameters to carry over.

=cut
sub period_bar
{
my ($script, $cur, $keep, $only) = @_;
my $qs = join('', map { '&'.&urlize($_).'='.&urlize($keep->{$_}) }
		  grep { defined($keep->{$_}) && $keep->{$_} ne '' }
		  sort keys %{$keep || { }});
my @p = $only ? grep { &indexof($_->[0], @$only) >= 0 } @PERIODS : @PERIODS;
return &ui_cluster([ map {
	&ui_action_button($text{$_->[1]},
		$_->[0] eq $cur ? 'primary' : 'neutral',
		{ 'href' => $script.'?period='.$_->[0].$qs,
		  'size' => 'small', 'icon' => '' }) } @p ],
	{ 'gap' => '4px' });
}

=head2 period_seconds(period)

Returns the length of a period in seconds, or 0 for all time.

=cut
sub period_seconds
{
my ($p) = @_;
my ($row) = grep { $_->[0] eq ($p // '') } @PERIODS;
return $row ? $row->[2] : 86400;
}

=head2 valid_period(period)

Returns the given period if it is one of the known ones, else the default.

=cut
sub valid_period
{
my ($p) = @_;
return (grep { $_->[0] eq ($p // '') } @PERIODS) ? $p :
       (grep { $_->[0] eq $config{'default_period'} } @PERIODS) ?
		$config{'default_period'} : '24h';
}

=head2 can_edit([what])

Returns 1 if the current user may make changes. What is edit (the
default), services or files.

=cut
sub can_edit
{
my ($what) = @_;
$what ||= 'edit';
return $access{$what} ? 1 : 0;
}

=head2 require_edit([what])

Stops with an error unless the current user may make changes.

=cut
sub require_edit
{
my ($what) = @_;
&can_edit($what) || &error($text{'eacl_'.($what || 'edit')});
}

=head2 result_page(page, title, ok, output, &links)

Prints the outcome of a cscli command : a success or error alert followed
by the command output, and return links.

=cut
sub result_page
{
my ($page, $title, $ok, $out, @links) = @_;
&page_header($page);
print &ui_card({
	'title' => $title,
	'state' => $ok ? 'success' : 'danger',
	'body' => &ui_alert_box($ok ? $text{'result_ok'} : $text{'result_failed'},
				$ok ? 'success' : 'danger').
		  ($out =~ /\S/ ? &ui_tag('pre', &html_escape($out),
					  { 'class' => 'ui_code_block' }) : ''),
	});
&page_footer(@links);
}

############################################################################
# Charts
############################################################################

# Chart colors follow the widget palette, so they suit light and dark
# schemes. ui-lib.pl has no chart widget, so the charts are SVG drawings
# styled by this one stylesheet, which is sent once per page.
my $chart_css_done;
sub chart_style
{
return '' if ($chart_css_done++);
my $css = join('',
	map { ".cs_s$_\{fill:var(--ui-series-$_)\}" } (1 .. 6)).
	'.cs_s0{fill:var(--ui-neutral)}'.
	'.cs_hl{fill:var(--ui-danger-soft)}'.
	'.cs_grid{stroke:var(--ui-border-soft);stroke-width:1}'.
	'.cs_axis{fill:var(--ui-fg-muted);font-size:10px;font-family:var(--ui-font)}'.
	'.cs_dot{fill:var(--ui-danger);fill-opacity:.7;stroke:var(--ui-surface);stroke-width:.8}'.
	'.cs_land{fill:var(--ui-surface-2);stroke:var(--ui-border);stroke-width:.4}'.
	'.cs_c1,.cs_c2,.cs_c3,.cs_c4{fill:var(--ui-warning)}'.
	'.cs_c1{fill-opacity:.25}.cs_c2{fill-opacity:.45}.cs_c3{fill-opacity:.65}.cs_c4{fill-opacity:.85}'.
	'.cs_chart{display:block;width:100%;height:auto}'.
	'.cs_legend{font-size:12px;color:var(--ui-fg-muted);white-space:nowrap}';
return &ui_tag('style', $css);
}

=head2 bar_chart(&buckets, &series, [&options])

Returns an SVG stacked bar chart. Each bucket is a hash ref with keys label
(tooltip), axis (optional axis label), values (series name to number) and
optionally highlight. Series is the list of series names, drawn in order
with palette colors 1 to 6; extra series share the neutral color. Options
are height and legend (0 to leave it out).

=cut
sub bar_chart
{
my ($buckets, $series, $opts) = @_;
$opts ||= { };
my ($w, $h) = (800, $opts->{'height'} || 160);
my ($top, $bottom) = (8, 18);
my $max = 0;
foreach my $b (@$buckets) {
	my $t = 0;
	$t += $b->{'values'}->{$_} || 0 foreach (keys %{$b->{'values'}});
	$b->{'total'} = $t;
	$max = $t if ($t > $max);
	}
return &ui_empty_state({ 'icon' => 'clock', 'title' => $text{'chart_empty'} })
	if (!$max);
my $n = scalar(@$buckets) || 1;
my $bw = $w / $n;
my $ph = $h - $top - $bottom;
my $svg = '';
foreach my $f (0.5, 1) {
	my $y = sprintf("%.1f", $h - $bottom - $f * $ph);
	$svg .= &ui_tag('line', undef, { 'class' => 'cs_grid', 'x1' => 0,
					 'x2' => $w, 'y1' => $y, 'y2' => $y });
	$svg .= &ui_tag('text', &fmt_num(int($max * $f)),
			{ 'class' => 'cs_axis', 'x' => 2, 'y' => $y + 11 });
	}
my %color;
for(my $i=0; $i<@$series; $i++) {
	$color{$series->[$i]} = $i < 6 ? 'cs_s'.($i + 1) : 'cs_s0';
	}
for(my $i=0; $i<$n; $i++) {
	my $b = $buckets->[$i];
	my $x = $i * $bw;
	if ($b->{'highlight'}) {
		$svg .= &ui_tag('rect', undef, { 'class' => 'cs_hl',
			'x' => sprintf("%.1f", $x), 'y' => $top,
			'width' => sprintf("%.1f", $bw), 'height' => $ph });
		}
	my $y = $h - $bottom;
	my @tip = ( $b->{'label'} );
	foreach my $s (@$series) {
		my $v = $b->{'values'}->{$s} || 0;
		next if (!$v);
		my $bh = $v / $max * $ph;
		$y -= $bh;
		push(@tip, "$s: $v");
		$svg .= &ui_tag('rect', &ui_tag('title', &html_escape("$b->{'label'}\n$s: $v")),
			{ 'class' => $color{$s}, 'x' => sprintf("%.1f", $x + $bw * 0.1),
			  'y' => sprintf("%.1f", $y), 'width' => sprintf("%.1f", $bw * 0.8),
			  'height' => sprintf("%.1f", $bh > 0.5 ? $bh : 0.5) });
		}
	if (defined($b->{'axis'})) {
		# Labels at the ends are aligned inwards, so they are not cut
		my ($ax, $anchor) = $i == 0 ? ($x, 'start') :
				    $i == $n - 1 ? ($x + $bw, 'end') :
						   ($x + $bw / 2, 'middle');
		$svg .= &ui_tag('text', &html_escape($b->{'axis'}),
			{ 'class' => 'cs_axis', 'x' => sprintf("%.1f", $ax),
			  'y' => $h - 4, 'text-anchor' => $anchor });
		}
	}
my $rv = &chart_style().&ui_tag('svg', $svg,
	{ 'class' => 'cs_chart', 'viewBox' => "0 0 $w $h",
	  'role' => 'img', 'aria-label' => $opts->{'title'} || $text{'chart_title'},
	  'preserveAspectRatio' => 'none' });
if (@$series > 1 && !defined($opts->{'legend'}) || $opts->{'legend'}) {
	# Each series name after a square of its bar color
	$rv .= &ui_cluster([ map {
		&ui_tag('span', &ui_tag('svg', &ui_tag('rect', undef,
				{ 'class' => $color{$_}, 'width' => 10, 'height' => 10,
				  'rx' => 2 }),
				{ 'width' => 10, 'height' => 10, 'viewBox' => '0 0 10 10',
				  'aria-hidden' => 'true' }).' '.
			&html_escape(&chart_series_label($_, $opts)),
			{ 'class' => 'cs_legend' }) } @$series ],
		{ 'gap' => '12px' });
	}
return $rv;
}

# chart_series_label(name, &options)
# Returns the legend text of a series, through the label function if any
sub chart_series_label
{
my ($s, $opts) = @_;
return ref($opts->{'label_fn'}) eq 'CODE' ? $opts->{'label_fn'}->($s) : $s;
}

=head2 time_buckets(&alerts, from, to, count, dimension, top)

Groups alerts into count equal time buckets between from and to, counting
the top values of a dimension as separate series and the rest as "other".
Returns ( &buckets, &series ) for bar_chart.

=cut
sub time_buckets
{
my ($alerts, $from, $to, $nb, $dim, $top) = @_;
$nb ||= 24;
my $size = ($to - $from) / $nb || 1;
my @series = map { $_->[0] }
	     &top_values(&count_values($alerts, $dim), $top || 4);
my %in_top = map { $_ => 1 } @series;
my $fmt = $to - $from <= 86400 ? '%H:%M' :
	  $to - $from <= 3 * 86400 ? '%d %b %H:%M' : '%d %b';
my @b;
for(my $i=0; $i<$nb; $i++) {
	my $s = $from + $i * $size;
	push(@b, { 'label' => POSIX::strftime($fmt, localtime($s)).' - '.
			      POSIX::strftime($fmt, localtime($s + $size)),
		   'values' => { },
		   'axis' => $i % int($nb / 6 || 1) == 0 ?
			     POSIX::strftime($fmt eq '%H:%M' ? '%H:%M' : '%d %b',
					     localtime($s)) : undef });
	}
my $other = $text{'chart_other'};
my $has_other = 0;
foreach my $a (@$alerts) {
	my $i = int(($a->{'start'} - $from) / $size);
	next if ($i < 0);
	$i = $nb - 1 if ($i >= $nb);
	my ($v) = &alert_values($a, $dim);
	if ($in_top{$v}) {
		$b[$i]->{'values'}->{$v}++;
		}
	else {
		$b[$i]->{'values'}->{$other}++;
		$has_other = 1;
		}
	}
push(@series, $other) if ($has_other);
return (\@b, \@series);
}

=head2 geo_chart(&points, [&country-counts])

Returns an SVG map of attack origins : the countries, shaded by their number
of alerts when counts by country code are given, with a dot for each place
the attacks come from. Each point is a hash ref with keys lat, lon, count
and label.

=cut
sub geo_chart
{
my ($points, $by_country) = @_;
$by_country ||= { };
my ($w, $h) = (720, 360);
my $svg = '';

# Countries, shaded in four steps up to the busiest one
my $cmax = 0;
foreach my $c (values %$by_country) { $cmax = $c if ($c > $cmax); }
foreach my $c (@{&world_outlines()}) {
	my ($cc, $name, $path) = @$c;
	my $n = $cc ne '-' ? $by_country->{$cc} || 0 : 0;
	my $step = $n && $cmax ? 1 + int(($n / $cmax) * 3.999) : 0;
	$svg .= &ui_tag('path', &ui_tag('title', &html_escape(
			$n ? &text('geo_country_tip', $name, $n) : $name)),
		{ 'class' => 'cs_land'.($step ? ' cs_c'.$step : ''), 'd' => $path });
	}

# Places the attacks come from, the biggest drawn first
my $max = 1;
foreach my $p (@$points) { $max = $p->{'count'} if ($p->{'count'} > $max); }
foreach my $p (sort { $b->{'count'} <=> $a->{'count'} } @$points) {
	next if (!defined($p->{'lat'}) || !defined($p->{'lon'}));
	my $x = ($p->{'lon'} + 180) / 360 * $w;
	my $y = (90 - $p->{'lat'}) / 180 * $h;
	my $r = 2.5 + 7 * sqrt($p->{'count'} / $max);
	$svg .= &ui_tag('circle', &ui_tag('title', &html_escape($p->{'label'})),
			{ 'class' => 'cs_dot', 'cx' => sprintf("%.1f", $x),
			  'cy' => sprintf("%.1f", $y), 'r' => sprintf("%.1f", $r) });
	}

# Leave out the empty far north and Antarctica
return &chart_style().&ui_tag('svg', $svg,
	{ 'class' => 'cs_chart', 'viewBox' => "0 10 $w 290", 'role' => 'img',
	  'aria-label' => $text{'geo_title'} });
}

=head2 world_outlines()

Returns the country outlines shipped with the module, as a list of
[ code, name, SVG path ] array refs, already projected onto the 720 by 360
map.

=cut
sub world_outlines
{
return $cache{'world'} if ($cache{'world'});
my @rv;
my $data = &read_file_contents("$module_root_directory/world.txt") // '';
foreach my $l (split(/\n/, $data)) {
	next if ($l =~ /^#/);
	my @f = split(/\t/, $l, 3);
	push(@rv, \@f) if (@f == 3 && $f[2] =~ /^[MZ\d., -]+$/);
	}
$cache{'world'} = \@rv;
return \@rv;
}

=head2 breakdown_card(&alerts, dimension, total, &link-params)

Returns a card listing the most frequent values of a dimension, each with a
bar showing its share of the alerts and a link that filters on it.

=cut
sub breakdown_card
{
my ($alerts, $dim, $total, $keep) = @_;
my @top = &top_values(&count_values($alerts, $dim), $config{'top_n'});
my $qs = join('', map { '&'.&urlize($_).'='.&urlize($keep->{$_}) }
		  grep { defined($keep->{$_}) && $keep->{$_} ne '' &&
			 $_ ne "f_$dim" } sort keys %{$keep || { }});
my @rows;
foreach my $t (@top) {
	my ($v, $c) = @$t;
	my $short = length($v) > 36 ? substr($v, 0, 34).'...' : $v;
	my $label = $dim eq 'country' ? &dim_label($dim, $v) : &dim_label($dim, $short);
	if ($v ne '-') {
		$label = &ui_tag('a', $label,
			{ 'href' => "alerts.cgi?f_$dim=".&urlize($v).$qs });
		}
	push(@rows, &ui_progress($c, { 'max' => $total || 1, 'inline' => 1,
				       'label_html' => $label,
				       'value' => "$c (".int($c * 100 / ($total || 1))."%)" }));
	}
return &ui_card({
	'title' => $text{'dim_'.$dim},
	'body' => @rows ? &ui_stack(\@rows, { 'gap' => '6px' }) :
		  &ui_empty_state({ 'title' => $text{'alerts_none'} }),
	});
}

############################################################################
# Shared dialogs
############################################################################

=head2 ban_dialog([return-url])

Returns a hidden dialog for adding a decision, opened by ui_dialog_button
or menu entries with the dialog ID ban_dialog and the value field filled.

=cut
sub ban_dialog
{
my ($return) = @_;
return '' if (!&can_edit());
return &ui_dialog({
	'id' => 'ban_dialog',
	'title' => $text{'ban_title'},
	'icon' => 'shield',
	'state' => 'danger',
	'form' => 'decision_save.cgi',
	'desc' => $text{'ban_desc'},
	'body' => &ui_hidden('action', 'add').
		  &ui_hidden('return', $return || 'decisions.cgi').
		  &ui_stack([
			&ui_field($text{'ban_value'},
				  &ui_textbox('value', '', 40, 0, 64, 'required'),
				  { 'for' => 'value', 'help' => $text{'ban_value_help'} }),
			&ui_field($text{'ban_type'},
				  &ui_select('type', 'ban', [ [ 'ban', $text{'type_ban'} ],
					[ 'captcha', $text{'type_captcha'} ],
					[ 'throttle', $text{'type_throttle'} ] ]),
				  { 'for' => 'type' }),
			&ui_field($text{'ban_duration'},
				  &ui_select('duration', '4h',
					[ map { [ $_, $text{'dur_'.$_} ] }
					      ('1h', '4h', '24h', '168h', '720h', '8760h') ]),
				  { 'for' => 'duration' }),
			&ui_field($text{'ban_reason'},
				  &ui_textbox('reason', 'manual ban (webmin)', 40, 0, 128),
				  { 'for' => 'reason' }),
			], { 'gap' => '10px' }),
	'buttons' => [ { 'label' => $text{'ban_ok'}, 'state' => 'danger',
			 'icon' => 'shield' } ],
	'close' => $text{'cancel'},
	});
}

=head2 allow_dialog([return-url])

Returns a hidden dialog for adding a value to an allowlist, opened with the
dialog ID allow_dialog and the value field filled.

=cut
sub allow_dialog
{
my ($return) = @_;
return '' if (!&can_edit());
my @lists = map { [ $_->{'name'}, $_->{'name'} ] } @{&get_allowlists()};
my $first = @lists ? $lists[0]->[0] : 'webmin';
return &ui_dialog({
	'id' => 'allow_dialog',
	'title' => $text{'allow_title'},
	'icon' => 'check-square',
	'state' => 'success',
	'form' => 'allowlist_save.cgi',
	'desc' => $text{'allow_desc'},
	'body' => &ui_hidden('action', 'add').
		  &ui_hidden('return', $return || 'allowlists.cgi').
		  &ui_stack([
			&ui_field($text{'allow_value'},
				  &ui_textbox('value', '', 40, 0, 64, 'required'),
				  { 'for' => 'value' }),
			&ui_field($text{'allow_list'},
				  @lists ? &ui_select('name', $first, \@lists, 1, 0, 1) :
					   &ui_textbox('name', $first, 30, 0, 64, 'required'),
				  { 'for' => 'name', 'help' => @lists ? undef :
						$text{'allow_list_new'} }),
			&ui_field($text{'allow_expire'},
				  &ui_select('expiration', '', [ [ '', $text{'allow_never'} ],
					map { [ $_, $text{'dur_'.$_} ] }
					    ('1h', '24h', '168h', '720h') ]),
				  { 'for' => 'expiration' }),
			&ui_field($text{'allow_comment'},
				  &ui_textbox('comment', '', 40, 0, 128),
				  { 'for' => 'comment' }),
			&ui_toggle({ 'name' => 'unban', 'checked' => 1,
				     'state' => 'success',
				     'label' => $text{'allow_unban'} }),
			], { 'gap' => '10px' }),
	'buttons' => [ { 'label' => $text{'allow_ok'}, 'state' => 'success',
			 'icon' => 'check' } ],
	'close' => $text{'cancel'},
	});
}

=head2 source_actions(value, [return-url])

Returns a small menu of actions for an attacking IP or range : show its
alerts, ban it, allowlist it and look it up in the CrowdSec CTI.

=cut
sub source_actions
{
my ($v, $return) = @_;
my $kind = &valid_ip($v) || '';
my @items = (
	{ 'label' => $text{'act_alerts'}, 'icon' => 'warning',
	  'href' => 'alerts.cgi?period=all&group=0&f_ip='.&urlize($v) },
	{ 'label' => $text{'act_decisions'}, 'icon' => 'shield',
	  'href' => 'decisions.cgi?q='.&urlize($v) },
	);
if (&can_edit() && $kind) {
	push(@items, '-',
		{ 'label' => $text{'act_ban'}, 'icon' => 'shield',
		  'state' => 'danger', 'dialog' => 'ban_dialog',
		  'values' => { 'value' => $v } },
		{ 'label' => $text{'act_allow'}, 'icon' => 'check-square',
		  'dialog' => 'allow_dialog', 'values' => { 'value' => $v } });
	}
if ($kind eq 'ip') {
	push(@items, '-',
		{ 'label' => $text{'act_cti'}, 'icon' => 'external',
		  'href' => 'https://app.crowdsec.net/cti/'.&urlize($v),
		  'attrs' => { 'target' => '_blank', 'rel' => 'noopener' } });
	}
return &ui_dropdown('', \@items, { 'icon' => 'ellipsis', 'caret' => 0,
				   'size' => 'small', 'align' => 'end',
				   'title' => $text{'act_more'} });
}

1;
