(function ($) {

  'use strict';

  /*
   * WordPress Media API is required.
   */
  if (
    typeof wp === 'undefined' ||
    !wp.media ||
    !wp.media.view ||
    !wp.media.view.MediaFrame
  ) {
    return;
  }

  const media = wp.media;

  const SelectFrame = media.view.MediaFrame.Select;

  if (!SelectFrame) {
    return;
  }

  /*
   * Extend the standard Select Media frame.
   */
  media.view.MediaFrame.Select = SelectFrame.extend({

    /**
     * Add SVG tab to the router.
     */
    browseRouter: function (routerView) {

      SelectFrame.prototype.browseRouter.apply(
        this,
        arguments
      );

      routerView.set({

        svg_only: {
          text: (
            typeof webdmitrievMediaSvgTab !== 'undefined' &&
            webdmitrievMediaSvgTab.tabLabel
          )
            ? webdmitrievMediaSvgTab.tabLabel
            : 'Only SVG',
          priority: 40
        }

      });
    },

    /**
     * Bind SVG tab events.
     */
    bindHandlers: function () {

      SelectFrame.prototype.bindHandlers.apply(
        this,
        arguments
      );

      this.on(
        'content:render:svg_only',
        this.renderSvgOnlyContent,
        this
      );
    },

    /**
     * Render SVG-only media library.
     */
    renderSvgOnlyContent: function () {

      const state = this.state();

      const svgLibrary = media.query({

        type: 'image',

        only_svg: 'true'

      });

      this.content.set(
        new media.view.AttachmentsBrowser({

          controller: this,

          collection: svgLibrary,

          selection: state.get(
            'selection'
          ),

          model: state,

          sortable: state.get(
            'sortable'
          ),

          search: true,

          filters: false,

          display: state.has(
            'display'
          )
            ? state.get('display')
            : undefined,

          dragInfo: undefined,

          SidebarView:
            media.view.Attachment.Details

        })
      );
    }

  });

})(jQuery);