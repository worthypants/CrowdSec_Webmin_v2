#!/usr/bin/perl
# notifications.cgi
# Notification rules : the profiles that decide what happens to an alert,
# the notification plugins they send to, and tests of each plugin

use strict;
use warnings;
require './crowdsec2-lib.pl'; ## no critic
our (%text, %in, %config);
&ReadParse();

my $plugins = &get_notifications();
my $profiles = &get_profiles();
&page_header('notifications');
print &ui_p(&html_escape($text{'notif_intro'}));

# Profiles : filter, decisions and the notifications each one sends
my @prow;
foreach my $p (@$profiles) {
	push(@prow, [
		&ui_tag('strong', &html_escape($p->{'name'})),
		join('<br>', map { &ui_code($_) } @{$p->{'filters'}}) || '-',
		&html_escape(join(', ', @{$p->{'decisions'}}) || '-'),
		@{$p->{'notifications'}} ?
			join(' ', map { &ui_badge($_, 'info', { 'small' => 1, 'icon' => 'bookmark' }) }
				  @{$p->{'notifications'}}) :
			&ui_badge($text{'notif_none_sent'}, 'neutral', { 'small' => 1, 'icon' => '' }),
		&html_escape($p->{'on_success'} || '-'),
		]);
	}
my $pfile = $config{'crowdsec_dir'}.'/profiles.yaml';
print &ui_card({
	'title' => $text{'notif_profiles'},
	'desc' => $text{'notif_profiles_desc'},
	'actions' => &can_edit('files') ?
		&ui_action_button($text{'notif_edit_profiles'}, 'neutral',
			{ 'href' => 'file_edit.cgi?file='.&urlize($pfile),
			  'icon' => 'edit', 'size' => 'small' }) : undef,
	'body' => @prow ? &ui_columns_table([ $text{'notif_col_profile'},
			$text{'notif_col_filters'}, $text{'notif_col_decisions'},
			$text{'notif_col_notifications'}, $text{'notif_col_next'} ],
			100, \@prow) :
		&ui_empty_state({ 'title' => $text{'notif_noprofiles'} }),
	});

# Plugins
my @cards;
foreach my $n (@$plugins) {
	my @act;
	if (&can_edit()) {
		push(@act, &ui_form_start('notification_test.cgi', 'post').
			   &ui_hidden('name', $n->{'name'}).
			   &ui_action_button($text{'notif_test'}, 'neutral',
				{ 'type' => 'submit', 'icon' => 'play', 'size' => 'small',
				  'disabled' => $n->{'configured'} ? 0 : 1 }).
			   &ui_form_end());
		}
	if (&can_edit('files') && $n->{'file'}) {
		push(@act, &ui_action_button($text{'notif_edit'}, 'neutral',
			{ 'href' => 'file_edit.cgi?file='.&urlize($n->{'file'}),
			  'icon' => 'edit', 'size' => 'small' }));
		}
	my $used = @{$n->{'profiles'}};
	push(@cards, &ui_card({
		'title_html' => &ui_svg_icon('bookmark').' '.&html_escape($n->{'name'}),
		'state' => !$n->{'configured'} ? undef : $used ? 'success' : 'info',
		'actions' => &ui_cluster(\@act, { 'gap' => '4px' }),
		'body' => &ui_dl([
			[ $text{'notif_type'}, &ui_code($n->{'type'}) ],
			[ $text{'notif_configured'}, $n->{'configured'} ?
				&ui_badge($text{'yes'}, 'success', { 'small' => 1 }) :
				&ui_badge($text{'notif_placeholder'}, 'warning', { 'small' => 1 }) ],
			[ $text{'notif_used_by'}, $used ?
				&html_escape(join(', ', @{$n->{'profiles'}})) :
				&ui_badge($text{'notif_unused'}, 'neutral', { 'small' => 1, 'icon' => '' }) ],
			[ $text{'notif_file'}, $n->{'file'} ? &ui_code($n->{'file'}) : '-' ],
			]),
		}));
	}
print &ui_section_title($text{'notif_plugins'});
print @cards ? &ui_grid(\@cards, { 'min' => '300px' }) :
	&ui_empty_state({ 'title' => $text{'notif_noplugins'} });
print &ui_note($text{'notif_howto'});
&page_footer();
