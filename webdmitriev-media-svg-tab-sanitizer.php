<?php
/**
 * Plugin Name:       WebDmitriev Media SVG Tab & Sanitizer
 * Description:       Adds a dedicated "SVG Only" tab to the WordPress media modal and enables secure, sanitized SVG uploads.
 * Version:           1.2.4
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            webdmitriev
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       webdmitriev-media-svg-tab-sanitizer
 * Domain Path:       /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/*
 * PHP 7.4+ is required.
 */
if ( version_compare( PHP_VERSION, '7.4', '<' ) ) {
	return;
}

define( 'WEBDMITRIEV_MEDIA_SVG_TAB_VERSION', '1.2.4' );

/*
 * Plugin files.
 */
require_once plugin_dir_path( __FILE__ ) . 'includes/class-svg-sanitizer.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/class-media-svg-admin.php';

/**
 * Initialize plugin.
 */
function webdmitriev_media_svg_tab_init() {

	$admin = new WebDmitriev_Media_SVG_Admin();

	$admin->init();
}

add_action(
	'plugins_loaded',
	'webdmitriev_media_svg_tab_init'
);
