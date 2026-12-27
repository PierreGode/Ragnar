# resource_monitor.py
"""
Resource monitoring for Raspberry Pi Zero W2
Prevents system hangs by monitoring and limiting resource usage
"""

import os
import logging
import subprocess
import threading
import time
from logger import Logger

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False

logger = Logger(name="resource_monitor", level=logging.INFO)


# ---------------------------------------------------------------------------
# Non-blocking CPU sampling
# ---------------------------------------------------------------------------
# psutil.cpu_percent(interval=N) SLEEPS the calling thread for N seconds to
# measure over that window. The status endpoints call it, and the dashboard
# polls those endpoints, so every tab switch / click paid a full ~1s stall
# (the "1-2 second delay when clicking on things" operators reported).
#
# Instead we sample in compute-since-last-call mode (interval=None), which
# returns instantly, and cache it — re-sampling at most once per
# _CPU_MIN_WINDOW seconds so each real sample still spans a meaningful window.
# Every caller shares this one cache, so the value stays consistent and no
# request ever blocks. The very first reading is 0.0 until the sampler primes.
_cpu_lock = threading.Lock()
_cpu_cached = 0.0
_cpu_primed = False
_cpu_sampled_at = 0.0
_CPU_MIN_WINDOW = 1.0  # minimum seconds between real psutil samples


def cpu_percent_nonblocking():
    """Instant system CPU-usage %, cached and sampled without ever blocking.

    A drop-in for ``psutil.cpu_percent(interval=1)`` that never sleeps: it uses
    the compute-since-last-call mode and caches the result, re-sampling at most
    once per ``_CPU_MIN_WINDOW`` seconds. Accuracy is a rolling average over
    roughly the poll interval; the first reading is 0.0 until primed.
    """
    global _cpu_cached, _cpu_primed, _cpu_sampled_at
    if not _HAS_PSUTIL:
        return 0.0
    now = time.monotonic()
    with _cpu_lock:
        if not _cpu_primed:
            try:
                psutil.cpu_percent(interval=None)  # prime; first call reads 0.0
            except Exception:
                return 0.0
            _cpu_primed = True
            _cpu_sampled_at = now
            return _cpu_cached
        if now - _cpu_sampled_at >= _CPU_MIN_WINDOW:
            try:
                _cpu_cached = psutil.cpu_percent(interval=None)
            except Exception:
                pass
            _cpu_sampled_at = now
        return _cpu_cached


class ResourceMonitor:
    """Monitor system resources and prevent overload on Pi Zero W2"""
    
    def __init__(self):
        self.logger = logger
        
        # Pi Zero W2 thresholds (ULTRA-conservative for 416MB actual usable RAM)
        # System has 512MB total but only ~416MB available for apps
        self.memory_warning_threshold = 60  # % - Start warning (lowered from 70%)
        self.memory_critical_threshold = 75  # % - Block new operations (lowered from 85%)
        self.cpu_warning_threshold = 80  # %
        self.cpu_critical_threshold = 95  # %
        
        # Monitoring state
        self.last_warning_time = 0
        self.warning_interval = 60  # Don't spam warnings more than once per minute
        
    def get_memory_usage(self):
        """Get current memory usage percentage"""
        if not _HAS_PSUTIL:
            return 0
        try:
            mem = psutil.virtual_memory()
            return mem.percent
        except Exception as e:
            self.logger.error(f"Error getting memory usage: {e}")
            return 0

    def get_cpu_usage(self):
        """Get current CPU usage percentage (non-blocking, cached rolling avg)."""
        if not _HAS_PSUTIL:
            return 0
        try:
            return cpu_percent_nonblocking()
        except Exception as e:
            self.logger.error(f"Error getting CPU usage: {e}")
            return 0

    def get_available_memory_mb(self):
        """Get available memory in MB"""
        if not _HAS_PSUTIL:
            return 999
        try:
            mem = psutil.virtual_memory()
            return mem.available / (1024 * 1024)
        except Exception as e:
            self.logger.error(f"Error getting available memory: {e}")
            return 0
    
    def is_system_healthy(self):
        """Check if system has enough resources for new operations"""
        mem_percent = self.get_memory_usage()
        cpu_percent = self.get_cpu_usage()
        
        if mem_percent >= self.memory_critical_threshold:
            current_time = time.time()
            if current_time - self.last_warning_time > self.warning_interval:
                self.logger.critical(
                    f"CRITICAL: Memory usage at {mem_percent:.1f}% - "
                    f"BLOCKING new operations to prevent system hang!"
                )
                self.last_warning_time = current_time
            return False
        
        if cpu_percent >= self.cpu_critical_threshold:
            current_time = time.time()
            if current_time - self.last_warning_time > self.warning_interval:
                self.logger.critical(
                    f"CRITICAL: CPU usage at {cpu_percent:.1f}% - "
                    f"BLOCKING new operations to prevent system hang!"
                )
                self.last_warning_time = current_time
            return False
        
        if mem_percent >= self.memory_warning_threshold:
            current_time = time.time()
            if current_time - self.last_warning_time > self.warning_interval:
                self.logger.warning(
                    f"WARNING: Memory usage at {mem_percent:.1f}% - "
                    f"System may slow down"
                )
                self.last_warning_time = current_time
        
        return True
    
    def can_start_operation(self, operation_name="operation", min_memory_mb=50):
        """
        Check if there's enough memory to start a new operation
        
        Args:
            operation_name: Name of the operation for logging
            min_memory_mb: Minimum MB of free memory required
        
        Returns:
            bool: True if operation can start, False otherwise
        """
        available_mb = self.get_available_memory_mb()
        
        if available_mb < min_memory_mb:
            self.logger.warning(
                f"Cannot start {operation_name}: "
                f"Only {available_mb:.1f}MB available, need {min_memory_mb}MB"
            )
            return False
        
        return self.is_system_healthy()
    
    def is_memory_pressure_critical(self):
        """
        Check if we're in critical memory pressure (< 80MB free)
        Emergency threshold for 416MB systems
        
        Returns:
            bool: True if critical memory pressure detected
        """
        available_mb = self.get_available_memory_mb()
        
        if available_mb < 80:
            self.logger.critical(
                f"🚨 CRITICAL MEMORY PRESSURE: Only {available_mb:.1f}MB free! "
                f"Emergency pause recommended."
            )
            return True
        elif available_mb < 120:
            self.logger.warning(
                f"⚠️  Memory pressure detected: {available_mb:.1f}MB free"
            )
            return False
        
        return False
    
    def get_system_status(self):
        """Get comprehensive system status"""
        if not _HAS_PSUTIL:
            return {
                'memory': {'percent': 0, 'status': 'ok', 'total_mb': 0, 'available_mb': 999, 'used_mb': 0},
                'cpu': {'percent': 0, 'status': 'ok'},
                'processes': 0, 'threads': 0,
                'healthy': True
            }
        try:
            mem = psutil.virtual_memory()
            cpu_percent = cpu_percent_nonblocking()

            # Get process count
            process_count = len(psutil.pids())

            # Get thread count (current process)
            try:
                thread_count = psutil.Process().num_threads()
            except:
                thread_count = 0

            status = {
                'memory': {
                    'total_mb': mem.total / (1024 * 1024),
                    'available_mb': mem.available / (1024 * 1024),
                    'used_mb': mem.used / (1024 * 1024),
                    'percent': mem.percent,
                    'status': self._get_status_level(mem.percent,
                                                     self.memory_warning_threshold,
                                                     self.memory_critical_threshold)
                },
                'cpu': {
                    'percent': cpu_percent,
                    'status': self._get_status_level(cpu_percent,
                                                     self.cpu_warning_threshold,
                                                     self.cpu_critical_threshold)
                },
                'processes': process_count,
                'threads': thread_count,
                'healthy': self.is_system_healthy()
            }

            return status

        except Exception as e:
            self.logger.error(f"Error getting system status: {e}")
            return {
                'memory': {'percent': 0, 'status': 'unknown'},
                'cpu': {'percent': 0, 'status': 'unknown'},
                'healthy': True  # Fail open if we can't check
            }
    
    def get_power_status(self):
        """Raspberry Pi power health from the SoC's throttle register.

        Matters because Ragnar's own peripherals cause the failure: USB Wi-Fi
        adapters (an Alfa draws ~0.5-1 A) can pull the 5 V rail below spec, and
        an under-volting Pi resets the whole board — which presents as "Ragnar
        crashed" with nothing in the logs, because the OS never got to write
        any. Without this the condition is invisible.

        Returns {'supported', 'undervoltage_now', 'undervoltage_occurred',
        'throttled_now', 'throttling_occurred', 'raw', 'status', 'message'}.
        'supported' is False off-Pi (no vcgencmd), where this is a no-op.
        """
        info = {'supported': False, 'undervoltage_now': False,
                'undervoltage_occurred': False, 'throttled_now': False,
                'throttling_occurred': False, 'raw': None,
                'status': 'unknown', 'message': None}
        try:
            r = subprocess.run(['vcgencmd', 'get_throttled'],
                               capture_output=True, text=True, timeout=3)
            if r.returncode != 0 or '=' not in (r.stdout or ''):
                return info
            value = int(r.stdout.strip().split('=', 1)[1], 16)
        except (OSError, ValueError, subprocess.SubprocessError):
            return info   # not a Pi, or vcgencmd unavailable

        info.update({
            'supported': True,
            'raw': hex(value),
            # Live bits (condition present right now)
            'undervoltage_now': bool(value & 0x1),
            'throttled_now': bool(value & 0x4),
            # Sticky bits (has happened since boot)
            'undervoltage_occurred': bool(value & 0x10000),
            'throttling_occurred': bool(value & 0x40000),
        })

        if info['undervoltage_now']:
            info['status'] = 'critical'
            info['message'] = (
                'UNDER-VOLTAGE RIGHT NOW — the 5V supply is below spec. Adding a '
                'USB WiFi adapter can reset the whole board. Use a stronger PSU '
                'or a powered USB hub for the dongles.')
        elif info['undervoltage_occurred']:
            info['status'] = 'warning'
            info['message'] = (
                'Under-voltage has occurred since boot. The supply has no headroom '
                'for another USB WiFi adapter — expect resets under load. Use a '
                'stronger PSU or a powered USB hub.')
        elif info['throttling_occurred']:
            info['status'] = 'warning'
            info['message'] = 'The SoC has throttled since boot (power or heat).'
        else:
            info['status'] = 'ok'
        return info

    def _get_status_level(self, value, warning_threshold, critical_threshold):
        """Determine status level (ok, warning, critical) based on value and thresholds"""
        if value >= critical_threshold:
            return 'critical'
        elif value >= warning_threshold:
            return 'warning'
        else:
            return 'ok'
    
    def force_garbage_collection(self):
        """Force Python garbage collection to free memory"""
        try:
            import gc
            import lazy_libs
            collected = gc.collect()
            lazy_libs.release_free_memory()
            self.logger.info(f"Garbage collection freed {collected} objects")
        except Exception as e:
            self.logger.error(f"Error during garbage collection: {e}")
    
    def log_system_status(self):
        """Log current system status"""
        status = self.get_system_status()
        self.logger.info(
            f"System Status - "
            f"Memory: {status['memory']['percent']:.1f}% ({status['memory']['status']}), "
            f"CPU: {status['cpu']['percent']:.1f}% ({status['cpu']['status']}), "
            f"Processes: {status['processes']}, "
            f"Threads: {status['threads']}"
        )


# Global instance
resource_monitor = ResourceMonitor()
