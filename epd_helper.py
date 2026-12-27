# epd_helper.py

import importlib
import logging
import time

logger = logging.getLogger(__name__)

# Known EPD types to try during auto-detection (most common first)
KNOWN_EPD_TYPES = [
    "epd2in13_V4",
    "epd2in13_V3",
    "epd2in13_V2",
    "epd2in7_V2",
    "epd2in7",
    "epd2in13",
    "epd2in9_V2",
    "epd3in7",
    "epd4in26",
    "gc9a01",
    "st7735s",
    "st7789v2",
    "whisplay",
    "ssd1306",
    "max7219_4panel",
    "max7219_8panel",
]

# How long an unchanged picture is trusted to still be on an LCD.
LCD_RESEND_SECONDS = 30

class EPDHelper:
    def __init__(self, epd_type):
        self.epd_type = epd_type
        self.epd = self._load_epd_module()
        # Panels without partial refresh (three-colour "B" models) declare a
        # minimum time between refreshes on their EPD class. They are drawn
        # init -> display -> sleep, only when the picture changed and at most
        # once per interval; the render loop can keep calling at its own pace.
        self.min_interval = float(getattr(self.epd, 'MIN_REFRESH_INTERVAL', 0) or 0)
        self._last_buf = None
        self._last_refresh = None
        self._asleep = False
        self._lcd_frame = None          # (picture, buffer, when) last sent to an LCD

    @property
    def slow_panel(self):
        """True for a panel that is redrawn at most once per min_interval."""
        return self.min_interval > 0

    def _slow_refresh(self, image, force=False):
        """Draw one frame on a slow panel: wake it, write both planes, put it
        back to sleep. Returns True when the panel was redrawn.

        Skipped when the picture is the one already on the panel, or when the
        last redraw was less than min_interval ago (unless force). A skipped
        frame is not queued: the render loop's next call brings the newest
        picture, so the panel catches up as soon as the interval has passed.
        """
        buf = bytes(self.epd.getbuffer(image))
        if buf == self._last_buf:
            return False
        now = time.monotonic()
        if (not force and self._last_refresh is not None
                and now - self._last_refresh < self.min_interval):
            return False
        # Counted before the attempt, so a failing panel is retried once per
        # interval too, not on every frame of the render loop.
        self._last_refresh = now
        self.epd.init()
        self._asleep = False
        try:
            self.epd.display(buf)
        finally:
            # Asleep (and the panel's power pin off) whether or not the
            # write went through.
            self._sleep_panel()
        self._last_buf = buf
        logger.info(f"{self.epd_type}: redrawn; next redraw no sooner than "
                    f"{int(self.min_interval)} s from now.")
        return True

    def _sleep_panel(self):
        if self._asleep:
            return
        self.epd.sleep()
        self._asleep = True

    def _load_epd_module(self):
        try:
            epd_module_name = f'resources.waveshare_epd.{self.epd_type}'
            epd_module = importlib.import_module(epd_module_name)
            return epd_module.EPD()
        except ImportError as e:
            logger.error(f"EPD module {self.epd_type} not found: {e}")
            raise
        except Exception as e:
            logger.error(f"Error loading EPD module {self.epd_type}: {e}")
            raise

    def init_full_update(self):
        try:
            if hasattr(self.epd, 'FULL_UPDATE'):
                self.epd.init(self.epd.FULL_UPDATE)
            elif hasattr(self.epd, 'lut_full_update'):
                self.epd.init(self.epd.lut_full_update)
            else:
                self.epd.init()
            self._asleep = False
            logger.info("EPD full update initialization complete.")
        except Exception as e:
            logger.error(f"Error initializing EPD for full update: {e}")
            raise

    def init_partial_update(self):
        if self.slow_panel:
            # Woken by _slow_refresh only when there is something to draw;
            # the render loop calls this before every frame.
            return
        try:
            if hasattr(self.epd, 'PART_UPDATE'):
                self.epd.init(self.epd.PART_UPDATE)
            elif hasattr(self.epd, 'lut_partial_update'):
                self.epd.init(self.epd.lut_partial_update)
            else:
                self.epd.init()
            logger.info("EPD partial update initialization complete.")
        except Exception as e:
            logger.error(f"Error initializing EPD for partial update: {e}")
            raise

    def display_partial(self, image):
        try:
            imw, imh = image.size
            epd_w, epd_h = self.epd.width, self.epd.height

            # Ensure image matches EPD dimensions before sending to driver
            # Allow swapped dimensions (90°/270° rotation) — getbuffer handles both orientations
            if (imw != epd_w or imh != epd_h) and (imw != epd_h or imh != epd_w):
                logger.warning(f"Image size {imw}x{imh} != EPD size {epd_w}x{epd_h}, resizing")
                image = image.resize((epd_w, epd_h))

            if self.slow_panel:
                self._slow_refresh(image)
                return

            # An LCD keeps its picture, so an unchanged one need not be converted
            # and sent again. 'shown' is None after anything else drew on the
            # panel; now and then the picture is sent anyway, in case it was lost.
            key = None
            if hasattr(self.epd, 'shown'):
                key = (image.mode, image.size, image.tobytes())
                last = self._lcd_frame
                if (last and self.epd.shown is last[1] and key == last[0]
                        and time.monotonic() - last[2] < LCD_RESEND_SECONDS):
                    return

            buf = self.epd.getbuffer(image)

            if hasattr(self.epd, 'displayPartial'):
                self.epd.displayPartial(buf)
            elif hasattr(self.epd, 'display_Partial'):
                import inspect
                sig = inspect.signature(self.epd.display_Partial)
                if len(sig.parameters) >= 5:
                    # V2-style: display_Partial(image, Xstart, Ystart, Xend, Yend)
                    self.epd.display_Partial(buf, 0, 0, epd_w, epd_h)
                else:
                    self.epd.display_Partial(buf)
            else:
                self.epd.display(buf)
            if key is not None:
                self._lcd_frame = (key, buf, time.monotonic())
            logger.info("Partial display update complete.")
        except Exception as e:
            logger.error(f"Error during partial display update: {e} (image={image.size if hasattr(image,'size') else '?'}, epd={self.epd.width}x{self.epd.height}, buf_len={len(buf) if 'buf' in dir() else '?'})")
            raise

    def clear(self):
        try:
            if self.slow_panel and self._asleep:
                self.epd.init()
                self._asleep = False
            self.epd.Clear()
            if self.slow_panel:
                # A clear is a full colour refresh too.
                self._last_buf = None
                self._last_refresh = time.monotonic()
            logger.info("EPD cleared.")
        except Exception as e:
            logger.error(f"Error clearing EPD: {e}")
            raise

    def display_full(self, image):
        """Display image on EPD using full update."""
        try:
            if self.slow_panel:
                # One-off screens (mode-switch notices) are drawn right away.
                self._slow_refresh(image, force=True)
                return
            self.epd.display(self.epd.getbuffer(image))
            logger.info("Full display update complete.")
        except Exception as e:
            logger.error(f"Error during full display update: {e}")
            raise

    def sleep(self):
        """Put EPD to sleep mode."""
        try:
            if self.slow_panel:
                # Already asleep after its last redraw; a second sleep would
                # write to the SPI port the driver has closed.
                self._sleep_panel()
                return
            self.epd.sleep()
            logger.info("EPD sleep mode activated.")
        except Exception as e:
            logger.error(f"Error putting EPD to sleep: {e}")
            raise

    @staticmethod
    def auto_detect(known_types=None):
        """Try each known EPD driver and return the first that initializes successfully.

        Returns:
            tuple: (epd_type_string, width, height) on success, or None if no display detected.
        """
        if known_types is None:
            known_types = KNOWN_EPD_TYPES

        for epd_type in known_types:
            try:
                logger.info(f"Auto-detect: trying {epd_type}...")
                helper = EPDHelper(epd_type)
                helper.epd.init()
                w, h = helper.epd.width, helper.epd.height
                try:
                    helper.epd.sleep()
                except Exception:
                    pass
                time.sleep(0.3)
                logger.info(f"Auto-detect: found {epd_type} ({w}x{h})")
                return (epd_type, w, h)
            except Exception as e:
                logger.debug(f"Auto-detect: {epd_type} failed: {e}")
                try:
                    helper.epd.sleep()
                except Exception:
                    pass
                time.sleep(0.3)
        logger.warning("Auto-detect: no e-paper display detected")
        return None