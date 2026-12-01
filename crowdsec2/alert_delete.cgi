#!/usr/bin/perl
# alert_delete.cgi
# Delete one alert, or all alerts from a source

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'alert_delete_err'});
&require_edit();

my ($rc, $out);
if ($in{'id'}) {
	$in{'id'} =~ /^\d+$/ || &error($text{'alert_eid'});
	($rc, $out) = &cscli_run('alerts', 'delete', '--id', $in{'id'});
	&webmin_log('delete', 'alert', $in{'id'});
	}
elsif ($in{'value'}) {
	my $kind = &valid_ip($in{'value'}) || &error($text{'dec_evalue'});
	($rc, $out) = &cscli_run('alerts', 'delete',
				 $kind eq 'range' ? '--range' : '--ip', $in{'value'});
	&webmin_log('delete', 'alerts', $in{'value'});
	}
else {
	&error($text{'alert_eid'});
	}
$rc && &error(&html_escape($out));
&redirect('alerts.cgi');
