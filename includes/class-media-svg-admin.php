<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebDmitriev_Media_SVG_Admin {

	/**
	 * Initialize hooks.
	 */
	public function init() {

		/*
		 * Allow SVG/SVGZ uploads.
		 */
		add_filter(
			'upload_mimes',
			array( $this, 'allow_svg_mime' )
		);

		/*
		 * Fix WordPress SVG file type detection.
		 */
		add_filter(
			'wp_check_filetype_and_ext',
			array( $this, 'fix_svg_filetype' ),
			10,
			5
		);

		/*
		 * Sanitize SVG before saving.
		 */
		add_filter(
			'wp_handle_upload_prefilter',
			array( $this, 'sanitize_svg_upload' )
		);

		/*
		 * SVG-only Media Library query.
		 */
		add_filter(
			'ajax_query_attachments_args',
			array( $this, 'filter_svg_ajax_query' )
		);

		/*
		 * SVG attachment metadata.
		 */
		add_filter(
			'wp_generate_attachment_metadata',
			array( $this, 'fix_svg_attachment_metadata' ),
			10,
			2
		);

		/*
		 * SVG data for Media Library JS.
		 */
		add_filter(
			'wp_prepare_attachment_for_js',
			array( $this, 'fix_svg_media_preview' ),
			10,
			3
		);

		/*
		 * Admin assets (JS tab + SVG thumbnails CSS).
		 */
		add_action(
			'admin_enqueue_scripts',
			array( $this, 'enqueue_admin_scripts' )
		);
	}

	/**
	 * Allow SVG and SVGZ.
	 *
	 * @param array $mimes
	 *
	 * @return array
	 */
	public function allow_svg_mime( $mimes ) {

		if ( current_user_can( 'upload_files' ) ) {

			$mimes['svg']  = 'image/svg+xml';
			$mimes['svgz'] = 'image/svg+xml';
		}

		return $mimes;
	}

	/**
	 * Fix WordPress file type detection.
	 *
	 * @param array       $data
	 * @param string      $file
	 * @param string      $filename
	 * @param array       $mimes
	 * @param string|null $real_mime
	 *
	 * @return array
	 */
	public function fix_svg_filetype(
		$data,
		$file,
		$filename,
		$mimes,
		$real_mime = null
	) {

		$extension = strtolower(
			pathinfo(
				$filename,
				PATHINFO_EXTENSION
			)
		);

		if ( 'svg' === $extension ) {

			return array(
				'ext'             => 'svg',
				'type'            => 'image/svg+xml',
				'proper_filename' => $filename,
			);
		}

		if ( 'svgz' === $extension ) {

			return array(
				'ext'             => 'svgz',
				'type'            => 'image/svg+xml',
				'proper_filename' => $filename,
			);
		}

		return $data;
	}

	/**
	 * Sanitize SVG/SVGZ before upload.
	 *
	 * @param array $file
	 *
	 * @return array
	 */
	public function sanitize_svg_upload( $file ) {

		if (
			empty( $file['name'] ) ||
			empty( $file['tmp_name'] )
		) {
			return $file;
		}

		$extension = strtolower(
			pathinfo(
				$file['name'],
				PATHINFO_EXTENSION
			)
		);

		if (
			! in_array(
				$extension,
				array( 'svg', 'svgz' ),
				true
			)
		) {
			return $file;
		}

		$file_path = $file['tmp_name'];

		if (
			! file_exists( $file_path ) ||
			! is_readable( $file_path )
		) {

			$file['error'] = __(
				'Unable to read SVG file.',
				'webdmitriev-media-svg-tab-sanitizer'
			);

			return $file;
		}

		$content = file_get_contents(
			$file_path
		);

		if (
			false === $content ||
			'' === $content
		) {

			$file['error'] = __(
				'Unable to read SVG file.',
				'webdmitriev-media-svg-tab-sanitizer'
			);

			return $file;
		}

		/*
		 * SVGZ = gzip compressed SVG.
		 */
		if ( 'svgz' === $extension ) {

			if ( ! function_exists( 'gzdecode' ) ) {

				$file['error'] = __(
					'SVGZ files are not supported on this server.',
					'webdmitriev-media-svg-tab-sanitizer'
				);

				return $file;
			}

			$svg = @gzdecode(
				$content
			);

			if ( false === $svg ) {

				$file['error'] = __(
					'Unable to decompress SVGZ file.',
					'webdmitriev-media-svg-tab-sanitizer'
				);

				return $file;
			}

		} else {

			$svg = $content;
		}

		/*
		 * Sanitize SVG.
		 */
		$clean_svg =
			WebDmitriev_SVG_Sanitizer::sanitize(
				$svg
			);

		if ( false === $clean_svg ) {

			$file['error'] = __(
				'Invalid or unsafe SVG file detected.',
				'webdmitriev-media-svg-tab-sanitizer'
			);

			return $file;
		}

		/*
		 * Compress SVGZ again.
		 */
		if ( 'svgz' === $extension ) {

			if ( ! function_exists( 'gzencode' ) ) {

				$file['error'] = __(
					'Unable to compress SVGZ file.',
					'webdmitriev-media-svg-tab-sanitizer'
				);

				return $file;
			}

			$clean_svg = gzencode(
				$clean_svg,
				9
			);

			if ( false === $clean_svg ) {

				$file['error'] = __(
					'Unable to compress SVGZ file.',
					'webdmitriev-media-svg-tab-sanitizer'
				);

				return $file;
			}
		}

		/*
		 * Save sanitized file.
		 */
		$result = file_put_contents(
			$file_path,
			$clean_svg
		);

		if ( false === $result ) {

			$file['error'] = __(
				'Unable to save sanitized SVG file.',
				'webdmitriev-media-svg-tab-sanitizer'
			);

			return $file;
		}

		/*
		 * Force correct MIME.
		 */
		$file['type'] = 'image/svg+xml';

		return $file;
	}

	/**
	 * Filter SVG-only AJAX query.
	 *
	 * @param array $query
	 *
	 * @return array
	 */
	public function filter_svg_ajax_query( $query ) {

		/*
		 * Nonce is already verified by WordPress core
		 * in wp_ajax_query_attachments().
		 */
		$query_args = array();

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Nonce is verified by WordPress core in wp_ajax_query_attachments().
		if (
			isset( $_REQUEST['query'] ) &&
			is_array( $_REQUEST['query'] )
		) {

			$query_args = map_deep(
				wp_unslash( $_REQUEST['query'] ),
				'sanitize_text_field'
			);
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		if (
			isset( $query_args['only_svg'] ) &&
			'true' === $query_args['only_svg']
		) {

			$query['post_mime_type'] = 'image/svg+xml';
		}

		return $query;
	}

	/**
	 * Generate SVG attachment metadata.
	 *
	 * WordPress does not generate normal image metadata for SVG.
	 * We provide the metadata ourselves.
	 *
	 * @param array $metadata
	 * @param int   $attachment_id
	 *
	 * @return array
	 */
	public function fix_svg_attachment_metadata(
		$metadata,
		$attachment_id
	) {

		$file = get_attached_file(
			$attachment_id
		);

		if ( ! $file ) {
			return $metadata;
		}

		$extension = strtolower(
			pathinfo(
				$file,
				PATHINFO_EXTENSION
			)
		);

		if (
			! in_array(
				$extension,
				array( 'svg', 'svgz' ),
				true
			)
		) {
			return $metadata;
		}

		/*
		 * Read SVG dimensions.
		 */
		$dimensions = $this->get_svg_dimensions(
			$file
		);

		$width  = $dimensions['width'];
		$height = $dimensions['height'];

		/*
		 * WordPress attachment metadata.
		 */
		$metadata = array(
			'width'  => $width,
			'height' => $height,
			'file'   => wp_basename( $file ),
			'sizes'  => array(),
		);

		return $metadata;
	}

	/**
	 * Prepare SVG attachment for Media Library.
	 *
	 * @param array                 $response
	 * @param WP_Post               $attachment
	 * @param array|string|false    $meta
	 *
	 * @return array
	 */
	public function fix_svg_media_preview(
		$response,
		$attachment,
		$meta
	) {

		if ( ! $attachment ) {
			return $response;
		}

		$mime = get_post_mime_type(
			$attachment->ID
		);

		if ( 'image/svg+xml' !== $mime ) {
			return $response;
		}

		$url = wp_get_attachment_url(
			$attachment->ID
		);

		if ( ! $url ) {
			return $response;
		}

		/*
		 * Get dimensions from metadata first.
		 */
		$width  = 100;
		$height = 100;

		if ( is_array( $meta ) ) {

			if (
				isset( $meta['width'] ) &&
				(int) $meta['width'] > 0
			) {
				$width = (int) $meta['width'];
			}

			if (
				isset( $meta['height'] ) &&
				(int) $meta['height'] > 0
			) {
				$height = (int) $meta['height'];
			}
		}

		/*
		 * Fallback: read SVG directly.
		 */
		if (
			100 === $width &&
			100 === $height
		) {

			$file = get_attached_file(
				$attachment->ID
			);

			if ( $file ) {

				$dimensions =
					$this->get_svg_dimensions(
						$file
					);

				$width  = $dimensions['width'];
				$height = $dimensions['height'];
			}
		}

		$response['type']    = 'image';
		$response['subtype'] = 'svg+xml';

		$response['url'] = $url;

		$response['width']  = $width;
		$response['height'] = $height;

		$response['sizes'] = array(
			'full' => array(
				'url'         => $url,
				'width'       => $width,
				'height'      => $height,
				'orientation' => (
					$width >= $height
				)
					? 'landscape'
					: 'portrait',
			),
		);

		return $response;
	}

	/**
	 * Read SVG dimensions.
	 *
	 * @param string $file
	 *
	 * @return array
	 */
	private function get_svg_dimensions( $file ) {

		$default = array(
			'width'  => 100,
			'height' => 100,
		);

		if (
			! file_exists( $file ) ||
			! is_readable( $file )
		) {
			return $default;
		}

		$extension = strtolower(
			pathinfo(
				$file,
				PATHINFO_EXTENSION
			)
		);

		$content = file_get_contents(
			$file
		);

		if (
			false === $content ||
			'' === $content
		) {
			return $default;
		}

		/*
		 * Decompress SVGZ.
		 */
		if ( 'svgz' === $extension ) {

			if (
				! function_exists( 'gzdecode' )
			) {
				return $default;
			}

			$content = @gzdecode(
				$content
			);

			if ( false === $content ) {
				return $default;
			}
		}

		$width  = null;
		$height = null;

		/*
		 * width="512"
		 * width="512px"
		 */
		if (
			preg_match(
				'/\bwidth\s*=\s*["\']\s*([\d.]+)\s*(?:px)?\s*["\']/i',
				$content,
				$matches
			)
		) {

			$width = (float) $matches[1];
		}

		/*
		 * height="512"
		 * height="512px"
		 */
		if (
			preg_match(
				'/\bheight\s*=\s*["\']\s*([\d.]+)\s*(?:px)?\s*["\']/i',
				$content,
				$matches
			)
		) {

			$height = (float) $matches[1];
		}

		/*
		 * If dimensions are missing,
		 * use viewBox.
		 *
		 * viewBox="0 0 512 512"
		 */
		if (
			( null === $width || null === $height ) &&
			preg_match(
				'/\bviewBox\s*=\s*["\']\s*' .
				'[-+]?(?:\d*\.)?\d+\s+' .
				'[-+]?(?:\d*\.)?\d+\s+' .
				'([\d.]+)\s+' .
				'([\d.]+)\s*["\']/i',
				$content,
				$matches
			)
		) {

			if ( null === $width ) {
				$width = (float) $matches[1];
			}

			if ( null === $height ) {
				$height = (float) $matches[2];
			}
		}

		/*
		 * Final fallback.
		 */
		$width = (
			null !== $width &&
			$width > 0
		)
			? (int) round( $width )
			: 100;

		$height = (
			null !== $height &&
			$height > 0
		)
			? (int) round( $height )
			: 100;

		return array(
			'width'  => max( 1, $width ),
			'height' => max( 1, $height ),
		);
	}

	/**
	 * Enqueue Media Library assets.
	 *
	 * Loaded only on admin screens where the
	 * WordPress media UI is available.
	 *
	 * @param string $hook
	 */
	public function enqueue_admin_scripts( $hook ) {

		if ( ! is_admin() ) {
			return;
		}

		/*
		 * Screens with the media library / media modal:
		 * library grid, post editors, site editor, widgets.
		 */
		$allowed_hooks = array(
			'upload.php',
			'post.php',
			'post-new.php',
			'site-editor.php',
			'widgets.php',
		);

		if ( ! in_array( $hook, $allowed_hooks, true ) ) {
			return;
		}

		wp_enqueue_script(
			'webdmitriev-media-svg-tab-sanitizer',
			plugins_url(
				'../assets/js/media-svg-tab.js',
				__FILE__
			),
			array(
				'jquery',
				'media-views',
			),
			WEBDMITRIEV_MEDIA_SVG_TAB_VERSION,
			true
		);

		wp_localize_script(
			'webdmitriev-media-svg-tab-sanitizer',
			'webdmitrievMediaSvgTab',
			array(
				'tabLabel' => __(
					'Only SVG',
					'webdmitriev-media-svg-tab-sanitizer'
				),
			)
		);

		/*
		 * SVG thumbnails in the Media Library.
		 * Scoped to media-related containers only.
		 */
		$css = '
			.media-icon img[src$=".svg"],
			.media-icon img[src$=".svgz"],
			.media-library .thumbnail img[src$=".svg"],
			.media-library .thumbnail img[src$=".svgz"],
			.attachments-browser .attachment-preview img[src$=".svg"],
			.attachments-browser .attachment-preview img[src$=".svgz"] {
				width: 100% !important;
				height: auto !important;
				max-width: 100% !important;
				object-fit: contain;
			}
			.media-modal .attachment .thumbnail img[src$=".svg"],
			.media-modal .attachment .thumbnail img[src$=".svgz"] {
				object-fit: contain;
			}
		';

		wp_register_style(
			'webdmitriev-media-svg-tab-sanitizer',
			false,
			array(),
			WEBDMITRIEV_MEDIA_SVG_TAB_VERSION
		);

		wp_enqueue_style(
			'webdmitriev-media-svg-tab-sanitizer'
		);

		wp_add_inline_style(
			'webdmitriev-media-svg-tab-sanitizer',
			$css
		);
	}
}