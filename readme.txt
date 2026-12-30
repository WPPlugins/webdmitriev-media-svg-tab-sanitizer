=== WebDmitriev Media SVG Tab & Sanitizer ===
Contributors: webdmitriev
Tags: svg, svg upload, media library, sanitizer, vector
Requires at least: 6.0
Tested up to: 7.2
Stable tag: 1.2.4
Requires PHP: 7.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Adds a dedicated "SVG Only" tab to the WordPress media modal and enables secure, sanitized SVG uploads.

== Description ==

WebDmitriev Media SVG Tab & Sanitizer makes working with SVG files in WordPress simple and safe.

WordPress blocks SVG uploads by default because SVG files can contain malicious code. This plugin solves both problems at once: it enables SVG/SVGZ uploads **and sanitizes every file on upload**, removing scripts, event handlers and dangerous URI schemes.

On top of that, it adds a dedicated "Only SVG" tab to the media modal, so your vector graphics never get lost among photos.

= Key Features =

* Secure SVG and SVGZ upload support with on-upload sanitization.
* Sanitizer removes `<script>`, `<iframe>`, `<embed>`, `<object>`, `<foreignObject>`, inline event handlers (`onclick`, `onload`, …) and `javascript:` / `vbscript:` / `data:` URIs.
* Dedicated "Only SVG" tab inside the WordPress media modal.
* Works with the block editor (Gutenberg `<MediaUpload />`) and the Classic Editor.
* Correct thumbnails and dimensions for SVG files in the media library (reads `width`/`height` or `viewBox`).
* Lightweight: no settings page, no database tables — activate and use.

= How the sanitizer works =

Every uploaded SVG/SVGZ file is parsed with DOMDocument (with network access and entity loading disabled). Dangerous tags and attributes are removed, the DOCTYPE is stripped, and only the clean `<svg>` element is saved. Unsafe files are rejected with a clear error message.

== Installation ==

1. Upload the `webdmitriev-media-svg-tab-sanitizer` folder to the `/wp-content/plugins/` directory (or install via Plugins → Add New).
2. Activate the plugin through the 'Plugins' menu in WordPress.
3. Upload SVG files via Media → Add New — they are sanitized automatically.
4. Open any post or page, open the media modal and select the "Only SVG" tab to see just your vector graphics.

== Frequently Asked Questions ==

= Is it safe to allow SVG uploads? =

SVG is XML and can contain JavaScript. This plugin sanitizes every uploaded SVG file: scripts, iframes, event handlers and dangerous URI schemes are removed before the file is saved. Files that cannot be sanitized are rejected.

= Does the plugin work with the block editor? =

Yes. The "Only SVG" tab appears in every standard WordPress media modal, including the block editor's image/upload pickers and the Classic Editor.

= Does the plugin change my existing SVG files? =

No. Sanitization happens only at upload time. Existing files are not modified.

= Are SVGZ (gzipped SVG) files supported? =

Yes, if your server has the zlib PHP extension. SVGZ files are decompressed, sanitized and compressed back on upload.

= Does the plugin add a settings page or database tables? =

No. The plugin is intentionally lightweight: there is nothing to configure and nothing is stored in the database.

== Screenshots ==

1. The "Only SVG" tab inside the WordPress media modal.
2. SVG files with correct thumbnails in the media library.

== Changelog ==

= 1.2.4 =
* Security: the sanitizer was rebuilt around allowlists — only known-safe SVG elements and attributes are kept, everything unknown (event handlers, formaction/poster, any future vector) is removed structurally instead of being chased case by case.
* Security: namespaced attributes are validated by namespace URI (xlink/xml), data: URIs are limited to embedded raster images, http(s) URLs are kept only on <a> links, and remote references are stripped from <use>.
* Security: added PHP tag stripping, raw-byte DOCTYPE removal with internal-DTD rejection, duplicate id removal, <use> nesting depth limit (Billion Laughs), file size and per-element attribute limits.
* Legit SVG features preserved: data-*/aria-* attributes, xml:space, xlink:href fragments, inline raster data images, safe <style> blocks.

= 1.2.3 =
* Security: element matching is now case-insensitive — mixed-case elements (e.g. <foreignObject>) can no longer slip through (stored XSS fix).
* Security: javascript:/vbscript: URIs are stripped from ANY attribute (formaction, poster, ...); data: URIs in URL attributes are limited to embedded raster images.
* Security: dangerous CSS (expression(), @import, -moz-binding, behavior:, scriptable url()) is removed from <style> elements and style attributes.
* Also blocked: form/input/button/textarea/select/option elements.

= 1.2.2 =
* Security: sanitizer now matches dangerous elements by local name in any namespace — namespace-prefixed elements (e.g. x:script bound to the SVG namespace) can no longer slip through (stored XSS fix).
* Security: href/src/action attributes are checked by local name too (any prefix), and xml-stylesheet processing instructions are removed.
* Also blocked: SVG Tiny handler/listener elements.

= 1.2.1 =
* Security: SMIL animation elements (animate/set) are now checked — animations targeting event handler attributes or carrying javascript:/vbscript:/data: URIs are removed (stored XSS fix).
* Removed deprecated libxml_disable_entity_loader() calls (not needed on PHP 7.4+, LIBXML_NONET is used).
* Admin CSS moved to wp_add_inline_style() and assets are loaded only on screens with the media UI (media library, post editors, site editor, widgets).

= 1.2.0 =
* Added plugin headers: Requires at least / Requires PHP / Domain Path.
* The "Only SVG" tab label is now translatable (wp_localize_script).
* Improved sanitization of media modal AJAX query parameters.
* Fixed deprecated libxml_disable_entity_loader() notice on PHP 8.0+.
* Added uninstall.php placeholder.

= 1.1.0 =
* SVG/SVGZ upload support with sanitization.
* "Only SVG" tab in the media modal.
* Correct SVG thumbnails and dimensions in the media library.

= 1.0.0 =
* Initial release.
