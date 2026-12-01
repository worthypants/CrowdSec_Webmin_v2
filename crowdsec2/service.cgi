#!/usr/bin/perl
# service.cgi
# Start, stop, restart or reload a CrowdSec service

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();
&error_setup($text{'svc_err'});
&require_edit('services');

my $svc = $in{'service'} // '';
&indexof($svc, &list_services()) >= 0 || &error($text{'svc_eservice'});
my $action = $in{'action'} // '';
$action =~ /^(start|stop|restart|reload)$/ || &error($text{'dec_eaction'});
my $out = &backquote_logged("systemctl ".quotemeta($action)." ".
			    quotemeta($svc)." 2>&1 </dev/null");
my $rc = $?;
&webmin_log($action, 'service', $svc);
if ($rc) {
	&result_page('index', &text('svc_efailed', $action, $svc), 0,
		     $out."\n".&backquote_command("systemctl status --no-pager -n 20 ".
						  quotemeta($svc)." 2>&1"),
		     'index.cgi', $text{'index_return'});
	exit;
	}
my $return = $in{'return'} && $in{'return'} =~ /^[\w.\-]+\.cgi(\?[^\s<>"]*)?$/ ?
	$in{'return'} : 'index.cgi';
&redirect($return);
