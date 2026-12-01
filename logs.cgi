#!/usr/bin/perl
# logs.cgi
# Recent lines of the CrowdSec, local API and bouncer logs

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

# Log files under /var/log, else the systemd journal of each service
my @sources;
foreach my $f (sort glob('/var/log/crowdsec*.log')) {
	push(@sources, [ 'file:'.$f, $f ]);
	}
foreach my $svc (&list_services()) {
	push(@sources, [ 'unit:'.$svc, &text('logs_journal', $svc) ]);
	}
my $src = $in{'src'} // '';
($src) = grep { $_->[0] eq $src } @sources;
$src ||= $sources[0];
my $lines = $in{'lines'} && $in{'lines'} =~ /^\d+$/ && $in{'lines'} <= 5000 ?
	$in{'lines'} : $config{'log_lines'};
my $grep = $in{'grep'} // '';
my $level = ($in{'level'} || '') =~ /^(error|warning|info)$/ ? $in{'level'} : '';

&page_header('logs');
print &ui_form_start('logs.cgi', 'get').
      &ui_cluster([
	&ui_select('src', $src ? $src->[0] : '', [ map { [ $_->[0], $_->[1] ] } @sources ]),
	&ui_select('level', $level, [ [ '', $text{'logs_all'} ],
		[ 'warning', $text{'logs_warning'} ], [ 'error', $text{'logs_error'} ] ]),
	&ui_textbox('lines', $lines, 5),
	&ui_search({ 'name' => 'grep', 'value' => $grep, 'width' => '14em',
		     'placeholder' => $text{'logs_grep_ph'} }),
	&ui_action_button($text{'logs_show'}, 'primary', { 'type' => 'submit',
							   'icon' => 'refresh' }),
	], { 'class' => 'ui_cluster_small', 'gap' => '6px' }).
      &ui_form_end();

my $out = '';
if ($src && $src->[0] =~ /^file:(.+)$/) {
	my $f = $1;
	$out = &backquote_command("tail -n ".int($lines * ($grep || $level ? 20 : 1)).
				  " ".quotemeta($f)." 2>&1");
	}
elsif ($src && $src->[0] =~ /^unit:(.+)$/) {
	$out = &backquote_command("journalctl --no-pager -o short-iso -n ".
		int($lines * ($grep || $level ? 20 : 1))." -u ".quotemeta($1)." 2>&1");
	}
my @l = split(/\n/, $out // '');
if ($level eq 'error') {
	@l = grep { /level=(error|fatal)|\b(ERRO|FATA|error)\b/i } @l;
	}
elsif ($level eq 'warning') {
	@l = grep { /level=(warn|warning|error|fatal)|\b(WARN|ERRO|FATA)\b/i } @l;
	}
@l = grep { index(lc($_), lc($grep)) >= 0 } @l if ($grep ne '');
@l = @l[-$lines .. -1] if (@l > $lines);
print &ui_card({
	'title' => $src ? $src->[1] : $text{'logs_none'},
	'desc' => &text('logs_count', scalar(@l)),
	'body' => @l ? &ui_tag('pre', &html_escape(join("\n", @l)),
			       { 'class' => 'ui_code_block' }) :
		       &ui_empty_state({ 'icon' => 'terminal', 'title' => $text{'logs_empty'} }),
	});
&page_footer();
