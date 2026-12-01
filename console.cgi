#!/usr/bin/perl
# console.cgi
# Connection to the CrowdSec Central API and online console : status,
# enrollment, and which data is shared

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in);
&ReadParse();

my $st = &get_console_status();
my $c = $st->{'console'} || { };
my $share = $st->{'sharing_options'} || { };
my ($capi, $capi_ok) = &api_status('capi');
my ($lapi, $lapi_ok) = &api_status('lapi');

&page_header('console');
print &ui_grid([
	&ui_card({
		'title' => $text{'con_status'},
		'body' => &ui_dl([
			[ $text{'con_enrolled'}, &yes_badge($c->{'enrolled'}) ],
			[ $text{'con_registered'}, &yes_badge($c->{'registered'}) ],
			[ $text{'con_authenticated'}, &yes_badge($c->{'authenticated'}) ],
			[ $text{'con_plan'}, &ui_badge($c->{'plan'} || '-', 'info', { 'icon' => '' }) ],
			[ $text{'con_decisions'}, &yes_badge($c->{'decision_management'}),
			  $text{'con_decisions_help'} ],
			]),
		'footer' => &ui_tag('a', &html_escape($text{'con_open'}),
			{ 'href' => 'https://app.crowdsec.net', 'target' => '_blank',
			  'rel' => 'noopener' }),
		}),
	&ui_card({
		'title' => $text{'con_apis'},
		'body' => &ui_stack([
			&ui_badge($text{'index_lapi'}.': '.($lapi_ok ? $text{'ok'} : $text{'failed'}),
				  $lapi_ok ? 'success' : 'danger'),
			&ui_tag('pre', &html_escape($lapi), { 'class' => 'ui_code_block' }),
			&ui_badge($text{'index_capi'}.': '.($capi_ok ? $text{'ok'} : $text{'failed'}),
				  $capi_ok ? 'success' : 'danger'),
			&ui_tag('pre', &html_escape($capi), { 'class' => 'ui_code_block' }),
			], { 'gap' => '8px' }),
		}),
	]);

# Sharing options
my @opts = ( 'manual', 'custom', 'tainted', 'context' );
if (&can_edit()) {
	print &ui_form_start('console_save.cgi', 'post');
	print &ui_hidden('action', 'share');
	print &ui_table_start($text{'con_share'}, 'width=100%', 2);
	foreach my $o (@opts) {
		print &ui_table_row($text{'con_share_'.$o},
			&ui_toggle({ 'name' => 'share_'.$o, 'checked' => $share->{$o} ? 1 : 0,
				     'state' => 'primary',
				     'label' => $text{'con_share_'.$o.'_desc'} }));
		}
	print &ui_table_end();
	print &ui_form_end([ [ undef, $text{'save'} ] ]);
	}
else {
	print &ui_card({ 'title' => $text{'con_share'},
		'body' => &ui_dl([ map { [ $text{'con_share_'.$_}, &yes_badge($share->{$_}) ] }
				       @opts ]) });
	}

# Enrollment
if (&can_edit()) {
	print &ui_form_start('console_save.cgi', 'post');
	print &ui_hidden('action', 'enroll');
	print &ui_table_start($text{'con_enroll'}, 'width=100%', 2);
	print &ui_table_row($text{'con_enroll_key'},
		&ui_textbox('key', '', 40, 0, 64, "autocomplete='off'").' '.
		&ui_help($text{'con_enroll_key_help'}));
	print &ui_table_row($text{'con_enroll_name'},
		&ui_opt_textbox('ename', '', 30, $text{'con_enroll_hostname'}));
	print &ui_table_row($text{'con_enroll_tags'},
		&ui_textbox('tags', '', 40));
	print &ui_table_row($text{'con_enroll_overwrite'},
		&ui_toggle({ 'name' => 'overwrite', 'state' => 'warning',
			     'label' => $text{'con_enroll_overwrite_desc'} }));
	print &ui_table_end();
	print &ui_form_end([ [ undef, $text{'con_enroll_ok'} ] ]);
	print &ui_note($text{'con_enroll_note'});
	}
&page_footer();

# yes_badge(value)
# Returns a yes or no badge
sub yes_badge
{
my ($v) = @_;
return $v ? &ui_badge($text{'yes'}, 'success', { 'small' => 1 }) :
	    &ui_badge($text{'no'}, 'neutral', { 'small' => 1, 'icon' => '' });
}
