#!/usr/bin/perl
# alerts_csv.cgi
# Export the alerts matching the explorer filters as CSV

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%in, %config, @DIMENSIONS);
&ReadParse();

my $now = time();
my %opts;
if ($in{'from'} && $in{'from'} =~ /^\d+$/ && $in{'to'} && $in{'to'} =~ /^\d+$/) {
	$opts{'since'} = $now - $in{'from'};
	$opts{'until'} = $now - $in{'to'} if ($in{'to'} < $now - 60);
	}
else {
	my $secs = &period_seconds(&valid_period($in{'period'}));
	$opts{'since'} = $secs if ($secs);
	}
my %filters = map { $_ => $in{'f_'.$_} }
	      grep { defined($in{'f_'.$_}) && $in{'f_'.$_} ne '' } @DIMENSIONS;
my $notest = defined($in{'test'}) ? ($in{'test'} ? 0 : 1) : $config{'exclude_test'};
my $alerts = &filter_alerts(&get_alerts(\%opts), \%filters, $notest);

print "Content-type: text/csv; charset=utf-8\n";
print "Content-Disposition: attachment; filename=\"crowdsec-alerts.csv\"\n\n";
my @cols = ( 'id', 'start', 'stop', 'scenario', 'scope', 'value', 'ip',
	     'country', 'as_number', 'as_name', 'events_count', 'origin',
	     'decisions', 'machine', 'message' );
print join(',', @cols), "\n";
foreach my $a (@$alerts) {
	my %r = ( %$a,
		  'start' => POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($a->{'start'})),
		  'stop' => POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($a->{'stop'})),
		  'decisions' => join(' ', map { "$_->{'type'}:$_->{'value'}" }
					     @{$a->{'decisions'}}) );
	print join(',', map { &csv_quote($r{$_}) } @cols), "\n";
	}

# csv_quote(value)
# Quotes a value for CSV, neutralizing spreadsheet formulas
sub csv_quote
{
my ($v) = @_;
$v //= '';
$v = "'".$v if ($v =~ /^[=+\-@]/ && $v !~ /^-?\d/);
$v =~ s/"/""/g;
return "\"$v\"";
}
