<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * SVG sanitizer — whitelist approach.
 *
 * Only known-safe SVG elements and attributes survive.
 * Everything else (unknown elements, unknown attributes,
 * event handlers, scriptable URIs, dangerous CSS) is removed.
 */
class WebDmitriev_SVG_Sanitizer {

	/**
	 * Reject files larger than this (DoS protection).
	 */
	const MAX_FILE_SIZE = 5242880; // 5 MB.

	/**
	 * Reject elements carrying more attributes than this
	 * (libxml parses many attributes in quadratic time).
	 */
	const MAX_ATTRIBUTES_PER_ELEMENT = 100;

	/**
	 * Maximum allowed nesting depth of <use> references
	 * (Billion Laughs protection).
	 */
	const MAX_USE_NESTING = 10;

	const SVG_NAMESPACE = 'http://www.w3.org/2000/svg';

	const XLINK_NAMESPACE = 'http://www.w3.org/1999/xlink';

	/**
	 * Sanitize SVG XML.
	 *
	 * @param string $svg
	 *
	 * @return string|false
	 */
	public static function sanitize( $svg ) {

		if (
			! is_string( $svg ) ||
			'' === trim( $svg )
		) {
			return false;
		}

		if (
			! class_exists( 'DOMDocument' ) ||
			! class_exists( 'DOMXPath' )
		) {
			return false;
		}

		if ( strlen( $svg ) > self::MAX_FILE_SIZE ) {
			return false;
		}

		/*
		 * Strip PHP tags before anything else.
		 */
		$svg = self::strip_php_tags( $svg );

		if ( '' === trim( $svg ) ) {
			return false;
		}

		/*
		 * Remove DOCTYPE on the raw bytes. A nested/leftover
		 * DOCTYPE means the input is rejected.
		 */
		$svg = self::remove_doctype( $svg );

		if ( false === $svg || '' === trim( $svg ) ) {
			return false;
		}

		/*
		 * Raw scan: one element with an absurd number of
		 * attributes is unsafe to hand to libxml at all.
		 */
		if ( self::has_too_many_attributes( $svg ) ) {
			return false;
		}

		$previous_internal_errors =
			libxml_use_internal_errors( true );

		$dom = new DOMDocument();

		/*
		 * LIBXML_NONET: never fetch anything over the network.
		 * No LIBXML_NOENT: entity expansion is not needed.
		 */
		$loaded = @$dom->loadXML(
			$svg,
			LIBXML_NONET | LIBXML_NOBLANKS
		);

		if ( ! $loaded ) {

			self::restore_libxml( $previous_internal_errors );

			return false;
		}

		/*
		 * A DTD can still reach libxml in an encoding the raw
		 * scanner could not read (UTF-16). If an internal
		 * subset survived to this point, reject the document.
		 */
		$doctype = $dom->doctype;

		if (
			null !== $doctype &&
			(
				'' !== trim( (string) $doctype->internalSubset ) ||
				$doctype->entities->length > 0 ||
				$doctype->notations->length > 0
			)
		) {

			self::restore_libxml( $previous_internal_errors );

			return false;
		}

		/*
		 * Root element must be <svg> in the SVG namespace
		 * (or no namespace — an HTML parser would still
		 * treat it as live SVG when inlined).
		 */
		$root = $dom->documentElement;

		if ( ! $root ) {

			self::restore_libxml( $previous_internal_errors );

			return false;
		}

		if ( 'svg' !== strtolower( $root->localName ) ) {

			self::restore_libxml( $previous_internal_errors );

			return false;
		}

		$root_namespace = (string) $root->namespaceURI;

		if (
			'' !== $root_namespace &&
			self::SVG_NAMESPACE !== $root_namespace
		) {

			self::restore_libxml( $previous_internal_errors );

			return false;
		}

		/*
		 * 1. Elements: keep only whitelisted tags.
		 * 2. Attributes: keep only whitelisted attributes.
		 * 3. Duplicate ids: keep the first only.
		 * 4. <use>: strip remote refs, limit nesting.
		 */
		self::clean_elements( $dom );
		self::clean_attributes( $dom );
		self::remove_duplicate_ids( $dom );
		self::sanitize_use_elements( $dom );

		$xpath = new DOMXPath( $dom );

		/*
		 * Remove a harmless leftover PUBLIC doctype node.
		 */
		if ( $dom->doctype ) {
			$dom->removeChild( $dom->doctype );
		}

		/*
		 * Remove processing instructions
		 * (xml-stylesheet can reference external XSLT).
		 */
		$pi_nodes = $xpath->query(
			'//processing-instruction()'
		);

		if ( false !== $pi_nodes ) {

			foreach ( $pi_nodes as $pi ) {

				if ( $pi->parentNode ) {
					$pi->parentNode->removeChild( $pi );
				}
			}
		}

		$clean_svg = $dom->saveXML(
			$dom->documentElement
		);

		self::restore_libxml( $previous_internal_errors );

		if (
			false === $clean_svg ||
			'' === trim( $clean_svg )
		) {
			return false;
		}

		return $clean_svg;
	}

	/**
	 * Allowed elements (lowercase local names).
	 *
	 * @return array
	 */
	private static function allowed_tags() {

		return array(
			'a',
			'altglyph',
			'altglyphdef',
			'altglyphitem',
			'animate',
			'animatecolor',
			'animatemotion',
			'animatetransform',
			'circle',
			'clippath',
			'defs',
			'desc',
			'ellipse',
			'feblend',
			'fecolormatrix',
			'fecomponenttransfer',
			'fecomposite',
			'feconvolvematrix',
			'fediffuselighting',
			'fedisplacementmap',
			'fedistantlight',
			'fedropshadow',
			'feflood',
			'fefunca',
			'fefuncb',
			'fefuncg',
			'fefuncr',
			'fegaussianblur',
			'feimage',
			'femerge',
			'femergenode',
			'femorphology',
			'feoffset',
			'fepointlight',
			'fespecularlighting',
			'fespotlight',
			'fetile',
			'feturbulence',
			'filter',
			'font',
			'g',
			'glyph',
			'glyphref',
			'hkern',
			'image',
			'line',
			'lineargradient',
			'marker',
			'mask',
			'metadata',
			'mpath',
			'path',
			'pattern',
			'polygon',
			'polyline',
			'radialgradient',
			'rect',
			'set',
			'stop',
			'style',
			'svg',
			'switch',
			'symbol',
			'text',
			'textpath',
			'title',
			'tref',
			'tspan',
			'use',
			'view',
			'vkern',
		);
	}

	/**
	 * Allowed attributes (lowercase node names).
	 *
	 * @return array
	 */
	private static function allowed_attributes() {

		return array(
			'accent-height',
			'accumulate',
			'additive',
			'alignment-baseline',
			'ascent',
			'attributename',
			'attributetype',
			'azimuth',
			'basefrequency',
			'baseline-shift',
			'begin',
			'bias',
			'by',
			'calcmode',
			'class',
			'clip',
			'clip-path',
			'clip-rule',
			'color',
			'color-interpolation',
			'color-interpolation-filters',
			'color-profile',
			'color-rendering',
			'cx',
			'cy',
			'd',
			'decoding',
			'diffuseconstant',
			'direction',
			'display',
			'divisor',
			'dominant-baseline',
			'dur',
			'dx',
			'dy',
			'edgemode',
			'elevation',
			'end',
			'fill',
			'fill-opacity',
			'fill-rule',
			'filter',
			'filterunits',
			'flood-color',
			'flood-opacity',
			'focusable',
			'font-family',
			'font-size',
			'font-size-adjust',
			'font-stretch',
			'font-style',
			'font-variant',
			'font-weight',
			'from',
			'fx',
			'fy',
			'g1',
			'g2',
			'glyph-name',
			'glyphref',
			'gradienttransform',
			'gradientunits',
			'height',
			'href',
			'id',
			'image-rendering',
			'in',
			'in2',
			'intercept',
			'k',
			'k1',
			'k2',
			'k3',
			'k4',
			'kernelmatrix',
			'kernelunitlength',
			'kerning',
			'keypoints',
			'keysplines',
			'keytimes',
			'lang',
			'lengthadjust',
			'letter-spacing',
			'lighting-color',
			'limitingconeangle',
			'local',
			'marker-end',
			'marker-mid',
			'marker-start',
			'markerheight',
			'markerunits',
			'markerwidth',
			'mask',
			'maskcontentunits',
			'maskunits',
			'max',
			'media',
			'method',
			'min',
			'mode',
			'name',
			'numoctaves',
			'offset',
			'opacity',
			'operator',
			'order',
			'orient',
			'orientation',
			'origin',
			'overflow',
			'paint-order',
			'path',
			'pathlength',
			'patterncontentunits',
			'patterntransform',
			'patternunits',
			'points',
			'pointsatx',
			'pointsaty',
			'pointsatz',
			'preservealpha',
			'preserveaspectratio',
			'primitiveunits',
			'r',
			'radius',
			'refx',
			'refy',
			'repeatcount',
			'repeatdur',
			'requiredextensions',
			'requiredfeatures',
			'restart',
			'result',
			'role',
			'rotate',
			'rx',
			'ry',
			'scale',
			'seed',
			'shape-rendering',
			'slope',
			'spacing',
			'specularconstant',
			'specularexponent',
			'spreadmethod',
			'startoffset',
			'stddeviation',
			'stitchtiles',
			'stop-color',
			'stop-opacity',
			'stroke',
			'stroke-dasharray',
			'stroke-dashoffset',
			'stroke-linecap',
			'stroke-linejoin',
			'stroke-miterlimit',
			'stroke-opacity',
			'stroke-width',
			'style',
			'surfacescale',
			'systemlanguage',
			'tabindex',
			'tablevalues',
			'target',
			'targetx',
			'targety',
			'text-anchor',
			'text-decoration',
			'text-rendering',
			'textlength',
			'title',
			'to',
			'transform',
			'type',
			'u1',
			'u2',
			'unicode',
			'unicode-bidi',
			'values',
			'version',
			'viewbox',
			'viewtarget',
			'visibility',
			'width',
			'widths',
			'word-spacing',
			'writing-mode',
			'x',
			'x1',
			'x2',
			'xchannelselector',
			'xmlns',
			'y',
			'y1',
			'y2',
			'ychannelselector',
			'z',
			'zoomandpan',
		);
	}

	/**
	 * Remove every element that is not whitelisted,
	 * dangerous SMIL animations and dangerous <style> blocks.
	 *
	 * @param DOMDocument $dom
	 */
	private static function clean_elements( $dom ) {

		$allowed = self::allowed_tags();

		$animation_tags = array(
			'animate',
			'animatecolor',
			'animatemotion',
			'animatetransform',
			'set',
		);

		$all_elements = $dom->getElementsByTagNameNS( '*', '*' );

		/*
		 * Collect first: the node list is live
		 * and changes while removing.
		 */
		$elements_to_remove = array();

		foreach ( $all_elements as $element ) {

			$local = strtolower( $element->localName );

			if ( ! in_array( $local, $allowed, true ) ) {

				$elements_to_remove[] = $element;
				continue;
			}

			if (
				in_array( $local, $animation_tags, true ) &&
				self::is_dangerous_animation( $element )
			) {

				$elements_to_remove[] = $element;
				continue;
			}

			if (
				'style' === $local &&
				self::is_dangerous_css( $element->textContent )
			) {

				$elements_to_remove[] = $element;
			}
		}

		foreach ( $elements_to_remove as $element ) {

			if ( $element && $element->parentNode ) {
				$element->parentNode->removeChild( $element );
			}
		}
	}

	/**
	 * Remove every attribute that is not whitelisted
	 * or carries a dangerous value.
	 *
	 * @param DOMDocument $dom
	 */
	private static function clean_attributes( $dom ) {

		$allowed = self::allowed_attributes();

		$xpath      = new DOMXPath( $dom );
		$attributes = $xpath->query( '//@*' );

		if ( false === $attributes ) {
			return;
		}

		foreach ( $attributes as $attribute ) {

			$node_name  = strtolower( $attribute->nodeName );
			$local_name = strtolower( $attribute->localName );

			$value = trim( $attribute->nodeValue );

			$normalized_value = strtolower(
				preg_replace( '/[\s\x00-\x20]+/', '', $value )
			);

			/*
			 * Namespaced attributes: decided by namespace URI,
			 * not by the (arbitrary) prefix. Anything from an
			 * unknown namespace is removed.
			 */
			if ( false !== strpos( $node_name, ':' ) ) {

				$namespace = (string) $attribute->namespaceURI;

				$is_allowed_namespaced =
					(
						self::XLINK_NAMESPACE === $namespace &&
						in_array( $local_name, array( 'href', 'title' ), true )
					) ||
					(
						'http://www.w3.org/XML/1998/namespace' === $namespace &&
						in_array( $local_name, array( 'id', 'lang', 'space' ), true )
					) ||
					'http://www.w3.org/2000/xmlns/' === $namespace;

				if ( ! $is_allowed_namespaced ) {

					$attribute->parentNode->removeAttribute(
						$attribute->nodeName
					);

					continue;
				}

			} elseif (
				0 === strpos( $node_name, 'data-' ) ||
				0 === strpos( $node_name, 'aria-' )
			) {
				/*
				 * data-* and aria-* are inert and useful
				 * (Figma exports, accessibility).
				 */

			} elseif ( ! in_array( $node_name, $allowed, true ) ) {

				/*
				 * Everything unknown is removed — this
				 * covers event handlers (on*), formaction,
				 * poster and any future vector.
				 */
				$attribute->parentNode->removeAttribute(
					$attribute->nodeName
				);

				continue;
			}

			/*
			 * Scriptable URI schemes anywhere.
			 */
			if (
				false !== strpos( $normalized_value, 'javascript:' ) ||
				false !== strpos( $normalized_value, 'vbscript:' )
			) {

				$attribute->parentNode->removeAttribute(
					$attribute->nodeName
				);

				continue;
			}

			/*
			 * Inline CSS in the style attribute, and any
			 * attribute value using url() (fill, filter,
			 * clip-path, markers, ...).
			 */
			if (
				(
					'style' === $local_name ||
					false !== strpos( $normalized_value, 'url(' )
				) &&
				self::is_dangerous_css( $value )
			) {

				$attribute->parentNode->removeAttribute(
					$attribute->nodeName
				);

				continue;
			}

			/*
			 * URL-carrying attributes: only fragments,
			 * embedded raster images, and http(s) links
			 * on <a> survive.
			 */
			if (
				'href' === $local_name ||
				'src' === $local_name
			) {

				$owner = strtolower(
					$attribute->parentNode->localName
				);

				$is_allowed_url = false;

				if ( 0 === strpos( $normalized_value, '#' ) ) {

					$is_allowed_url = true;

				} elseif (
					preg_match(
						'#^data:image/(png|gif|jpe?g|webp|avif|bmp|x-icon)[;,]#i',
						$normalized_value
					)
				) {

					$is_allowed_url = true;

				} elseif (
					'a' === $owner &&
					preg_match( '#^https?://#i', $normalized_value )
				) {

					$is_allowed_url = true;
				}

				if ( ! $is_allowed_url ) {

					$attribute->parentNode->removeAttribute(
						$attribute->nodeName
					);

					continue;
				}
			}
		}
	}

	/**
	 * Keep only the first element with a given id.
	 *
	 * @param DOMDocument $dom
	 */
	private static function remove_duplicate_ids( $dom ) {

		$seen = array();

		foreach ( $dom->getElementsByTagNameNS( '*', '*' ) as $element ) {

			if ( ! $element->hasAttribute( 'id' ) ) {
				continue;
			}

			$id = $element->getAttribute( 'id' );

			if ( isset( $seen[ $id ] ) ) {

				$element->removeAttribute( 'id' );

			} else {

				$seen[ $id ] = true;
			}
		}
	}

	/**
	 * Strip remote references from <use> and remove
	 * <use> elements nested deeper than the limit.
	 *
	 * @param DOMDocument $dom
	 */
	private static function sanitize_use_elements( $dom ) {

		$by_id = array();
		$uses  = array();

		foreach ( $dom->getElementsByTagNameNS( '*', '*' ) as $element ) {

			if ( $element->hasAttribute( 'id' ) ) {
				$by_id[ $element->getAttribute( 'id' ) ] = $element;
			}

			if ( 'use' === strtolower( $element->localName ) ) {
				$uses[] = $element;
			}
		}

		foreach ( $uses as $use ) {

			$href = self::get_use_href( $use );

			if ( '' === $href ) {
				continue;
			}

			/*
			 * Remote reference (other.svg#x, //host/x#y, ...).
			 * Strip the href: the <use> becomes inert.
			 */
			if ( '#' !== substr( $href, 0, 1 ) ) {

				$use->removeAttribute( 'href' );
				$use->removeAttributeNS(
					self::XLINK_NAMESPACE,
					'href'
				);

				continue;
			}

			/*
			 * Local reference: limit the nesting depth
			 * of use → use → ... chains.
			 */
			$depth = self::use_reference_depth(
				substr( $href, 1 ),
				$by_id,
				array(),
				1
			);

			if ( $depth > self::MAX_USE_NESTING && $use->parentNode ) {
				$use->parentNode->removeChild( $use );
			}
		}
	}

	/**
	 * Get the effective href of a <use> element.
	 *
	 * @param DOMElement $use
	 *
	 * @return string
	 */
	private static function get_use_href( $use ) {

		$href = trim( (string) $use->getAttribute( 'href' ) );

		if ( '' === $href ) {

			$href = trim(
				(string) $use->getAttributeNS(
					self::XLINK_NAMESPACE,
					'href'
				)
			);
		}

		return $href;
	}

	/**
	 * Depth of a chain of local <use> references.
	 * Cycles stop at the first repeated id.
	 *
	 * @param string $id
	 * @param array  $by_id
	 * @param array  $seen
	 * @param int    $depth
	 *
	 * @return int
	 */
	private static function use_reference_depth(
		$id,
		$by_id,
		$seen,
		$depth
	) {

		if (
			$depth > self::MAX_USE_NESTING + 1 ||
			isset( $seen[ $id ] ) ||
			! isset( $by_id[ $id ] )
		) {
			return $depth;
		}

		$seen[ $id ] = true;

		$max_depth = $depth;

		foreach (
			$by_id[ $id ]->getElementsByTagNameNS( '*', '*' )
			as $inner
		) {

			if ( 'use' !== strtolower( $inner->localName ) ) {
				continue;
			}

			$href = self::get_use_href( $inner );

			if ( '' === $href || '#' !== substr( $href, 0, 1 ) ) {
				continue;
			}

			$inner_depth = self::use_reference_depth(
				substr( $href, 1 ),
				$by_id,
				$seen,
				$depth + 1
			);

			$max_depth = max( $max_depth, $inner_depth );
		}

		return $max_depth;
	}

	/**
	 * Strip PHP tags, including ones hidden inside
	 * other tags (repeated until stable).
	 *
	 * @param string $svg
	 *
	 * @return string
	 */
	private static function strip_php_tags( $svg ) {

		$previous = null;

		while ( $previous !== $svg ) {

			$previous = $svg;

			$svg = preg_replace(
				'/<\?(?:php|=)?.*?\?>/is',
				'',
				$svg
			);
		}

		return (string) $svg;
	}

	/**
	 * Remove DOCTYPE declarations (with balanced internal
	 * subsets) from the raw input. If a DOCTYPE is still
	 * present afterwards, the input is rejected.
	 *
	 * @param string $svg
	 *
	 * @return string|false
	 */
	private static function remove_doctype( $svg ) {

		$output = '';
		$offset = 0;
		$length = strlen( $svg );
		$lower  = strtolower( $svg );

		while ( false !== ( $start = strpos( $lower, '<!doctype', $offset ) ) ) {

			$output .= substr( $svg, $offset, $start - $offset );

			$depth = 0;
			$i     = $start + 9;

			while ( $i < $length ) {

				$char = $svg[ $i ];

				// Skip DTD comments.
				if ( '<' === $char && '<!--' === substr( $svg, $i, 4 ) ) {

					$comment_end = strpos( $svg, '-->', $i + 4 );

					if ( false === $comment_end ) {
						$i = $length;
						break;
					}

					$i = $comment_end + 3;
					continue;
				}

				// Skip quoted strings.
				if ( '"' === $char || "'" === $char ) {

					$string_end = strpos( $svg, $char, $i + 1 );

					if ( false === $string_end ) {
						$i = $length;
						break;
					}

					$i = $string_end + 1;
					continue;
				}

				if ( '[' === $char ) {
					$depth++;
				} elseif ( ']' === $char && $depth > 0 ) {
					$depth--;
				} elseif ( '>' === $char && 0 === $depth ) {
					$i++;
					break;
				}

				$i++;
			}

			$offset = $i;
			$lower  = strtolower( $svg );
		}

		$output .= substr( $svg, $offset );

		/*
		 * Removing one DOCTYPE can join the text around it
		 * into a new one — reject instead of rescanning.
		 */
		if ( false !== stripos( $output, '<!doctype' ) ) {
			return false;
		}

		return $output;
	}

	/**
	 * Raw scan: does any start tag carry more than
	 * MAX_ATTRIBUTES_PER_ELEMENT attributes?
	 *
	 * @param string $markup
	 *
	 * @return bool
	 */
	private static function has_too_many_attributes( $markup ) {

		$length = strlen( $markup );
		$offset = 0;

		while ( false !== ( $start = strpos( $markup, '<', $offset ) ) ) {

			$next = $start + 1;

			if ( $next >= $length ) {
				break;
			}

			$skip_to = null;

			if ( '!--' === substr( $markup, $next, 3 ) ) {
				$skip_to = '-->';
			} elseif ( '![CDATA[' === substr( $markup, $next, 8 ) ) {
				$skip_to = ']]>';
			} elseif (
				'?' === $markup[ $next ] ||
				'!' === $markup[ $next ] ||
				'/' === $markup[ $next ]
			) {
				$skip_to = '>';
			}

			if ( null !== $skip_to ) {

				$end = strpos( $markup, $skip_to, $next );

				if ( false === $end ) {
					return false;
				}

				$offset = $end + strlen( $skip_to );
				continue;
			}

			$attributes = 0;
			$i          = $next;

			while ( $i < $length ) {

				$i += strcspn( $markup, '"\'=>', $i );

				if ( $i >= $length || '>' === $markup[ $i ] ) {
					break;
				}

				if ( '=' === $markup[ $i ] ) {

					$attributes++;

					if ( $attributes > self::MAX_ATTRIBUTES_PER_ELEMENT ) {
						return true;
					}

					$i++;
					continue;
				}

				$quote = $markup[ $i ];
				$close = strpos( $markup, $quote, $i + 1 );

				if ( false === $close ) {
					return false;
				}

				$i = $close + 1;
			}

			$offset = $i + 1;
		}

		return false;
	}

	/**
	 * Check whether a SMIL animation element is dangerous.
	 *
	 * @param DOMElement $element
	 *
	 * @return bool
	 */
	private static function is_dangerous_animation( $element ) {

		$attribute_name = strtolower(
			trim( (string) $element->getAttribute( 'attributeName' ) )
		);

		/*
		 * Animating an event handler attribute
		 * (onclick, onload, ...) is never safe.
		 */
		if ( 0 === strpos( $attribute_name, 'on' ) ) {
			return true;
		}

		foreach ( array( 'values', 'from', 'to', 'by' ) as $attr ) {

			if ( ! $element->hasAttribute( $attr ) ) {
				continue;
			}

			$normalized = strtolower(
				preg_replace(
					'/\s+/',
					'',
					(string) $element->getAttribute( $attr )
				)
			);

			if (
				false !== strpos( $normalized, 'javascript:' ) ||
				false !== strpos( $normalized, 'vbscript:' ) ||
				false !== strpos( $normalized, 'data:' )
			) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Check whether CSS text is dangerous.
	 *
	 * @param string $css
	 *
	 * @return bool
	 */
	private static function is_dangerous_css( $css ) {

		$normalized = strtolower(
			preg_replace( '/\s+/', '', (string) $css )
		);

		$needles = array(
			'javascript:',
			'vbscript:',
			'expression(',
			'@import',
			'behavior:',
			'-moz-binding',
		);

		foreach ( $needles as $needle ) {

			if ( false !== strpos( $normalized, $needle ) ) {
				return true;
			}
		}

		/*
		 * url() with a scriptable scheme.
		 * Embedded raster data images are allowed.
		 */
		if (
			preg_match(
				'#url\s*\(\s*[\'"]?\s*(javascript:|vbscript:|data:(?!image/(png|gif|jpe?g|webp|avif|bmp|x-icon)))#i',
				(string) $css
			)
		) {
			return true;
		}

		return false;
	}

	/**
	 * Restore libxml state.
	 *
	 * @param bool $previous_internal_errors
	 */
	private static function restore_libxml( $previous_internal_errors ) {

		libxml_clear_errors();

		libxml_use_internal_errors( $previous_internal_errors );
	}
}
