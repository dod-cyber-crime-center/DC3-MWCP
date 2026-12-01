"""Utilities for setting up logging."""
import copy
import errno
import logging.config
import logging.handlers
import multiprocessing as mp
import os
import platform
import sys
import threading
import traceback
import warnings
from collections import deque

import platformdirs
import yaml

from mwcp.config import settings

# Queue used to send over log messages from child to main process.
# Created only when multiprocessing logging is started.
mp_queue = None
_listener_thread = None
_listener_lock = threading.Lock()


class LevelCharFilter(logging.Filter):
    """Logging filter used to add a 'level_char' format variable."""

    def filter(self, record):
        if record.levelno >= logging.ERROR:
            record.level_char = "!"
        elif record.levelno >= logging.WARN:
            record.level_char = "-"
        elif record.levelno >= logging.INFO:
            record.level_char = "+"
        elif record.levelno >= logging.DEBUG:
            record.level_char = "*"
        else:
            record.level_char = " "
        return True


class DemoteToDebug(logging.Filter):
    """
    Demotes all logs to DEBUG level.
    Useful to silence loud libraries without removing their logs.
    """

    def __init__(self, logger_name: str, level: int = logging.WARN):
        """
        :param logger_name: Logger to demote.
        :param level: Highest logging level to demote.
        """
        super().__init__()
        self.logger_name = logger_name
        self.level = level

    def filter(self, record: logging.LogRecord) -> bool:
        # apply only to chosen library
        if not record.name.startswith(self.logger_name):
            return True

        # demote record to DEBUG level if within highest requested level.
        if logging.DEBUG < record.levelno <= self.level:
            record.levelno = logging.DEBUG
            record.levelname = "DEBUG"
        return True


class MPRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """
    Handle the uncommon case of the log attempting to roll over when
    another process has the log open. This only happens on Windows, and
    the log ends up being a handful of KBs greater than 1024. Entries
    are still written, and the rollover happens if/when the MainProcess is
    the only process with the log file open.
    """

    def __init__(self, filename, **kwargs):
        # Expand and variables and home directories and make path if it doesn't exist.
        filename = os.path.expandvars(os.path.expanduser(filename))

        # If path is relative, add to standard log directory.
        if not os.path.isabs(filename):
            filename = os.path.join(platformdirs.user_log_dir("mwcp", appauthor="dc3"), filename)

        directory = os.path.dirname(filename)
        if not os.path.exists(directory):
            os.makedirs(directory)
        super(MPRotatingFileHandler, self).__init__(filename, **kwargs)

    def doRollover(self):
        """
        Attempt to roll over to the next log file. If the current file
        is locked (Windows issue), keep writing to the original file until
        it is unlocked.

        :return:
        """
        try:
            super(MPRotatingFileHandler, self).doRollover()
        except OSError as e:
            if not (sys.platform == "win32" and e.errno == errno.EACCES):
                raise


class MPChildHandler(logging.Handler):
    """
    Simple handler for child processes.

    Ensures pickle-ability and sends the record entry to the queue.
    """

    def __init__(self, log_queue):
        super(MPChildHandler, self).__init__()
        self.queue = log_queue

    def emit(self, record):
        if record.exc_info:
            record.exc_text = "".join(traceback.format_exception(*record.exc_info))
            record.exc_info = None

        self.queue.put(record)


class ListHandler(logging.Handler):
    """
    Log to a list, with an optional maximum number of records to store.

    Full records are available with the `records` property, and messages (i.e.
    the text of the log entry) at available with the `messages` property.
    """

    def __init__(self, entries=None):
        """
        Behaves essentially identical to any other handler.

        The only option is max_entries, to specify the max number of log
        entries kept. By default, no limit.

        :param int entries: Maximum number of records to store.
        """
        super(ListHandler, self).__init__()

        self._deque = deque(maxlen=entries)

    def __copy__(self):
        new_handler = ListHandler()
        # Actually copy the deque, otherwise we'll get double entries
        new_handler._deque = copy.copy(self._deque)
        return new_handler

    def emit(self, record):
        msg = self.format(record)
        record.formatted_msg = msg
        self._deque.append(record)

    def clear(self):
        return self._deque.clear()

    @property
    def records(self):
        """
        List of the last `max_entries` records logged.
        """
        return list(self._deque)

    @property
    def messages(self):
        """
        List of the last `max_entries` formatted messages logged.
        """
        return [record.formatted_msg for record in self._deque]


def start_listener():
    """Start the listener thread and queue for multi-process logging."""
    global mp_queue, _listener_thread

    if mp.current_process().name != "MainProcess":
        return None

    with _listener_lock:
        if _listener_thread:
            return mp_queue

        mp_queue = mp.Queue()

        def _mp_log_listener(log_queue):
            while True:
                record = log_queue.get()
                if record is None:
                    break
                _logger = logging.getLogger(record.name)
                if _logger.isEnabledFor(record.levelno):
                    _logger.handle(record)

        _listener_thread = threading.Thread(target=_mp_log_listener, args=(mp_queue,))
        _listener_thread.daemon = True
        _listener_thread.start()
        return mp_queue


def stop_listener():
    """Stop the listener and close its queue after multiprocessing work finishes."""
    global mp_queue, _listener_thread

    with _listener_lock:
        if not _listener_thread:
            return

        queue = mp_queue
        listener_thread = _listener_thread
        queue.put(None)
        listener_thread.join()
        queue.close()
        queue.join_thread()
        mp_queue = None
        _listener_thread = None


def setup_logging(default_level=logging.INFO, queue=None):
    """
    Sets up logging using default log config file or log config file set by 'MWCP_LOG_CFG'

    :param default_level: Default log level to set to if config file fails.
    :param queue: Queue used to pass logs to.
    """
    if queue:
        assert mp.current_process().name != "MainProcess"
        logging.root.addHandler(MPChildHandler(queue))
        # If on Windows, allow all records to pass through, this is necessary because Windows
        # subprocesses don't duplicate the global state like posix systems.
        # Therefore, we have to pass all log messages through since effective
        # log level is unknown.
        if "Windows" in platform.platform():
            logging.root.setLevel(logging.DEBUG)
    else:
        if log_config := settings.get("log_config_path"):
            try:
                with open(log_config, "rt") as f:
                    config = yaml.safe_load(f.read())
                logging.config.dictConfig(config)
            except IOError as e:
                warnings.warn("Unable to set log config file: {} with error: {}".format(log_config, e))
                logging.basicConfig(level=default_level)
        else:
            logging.basicConfig()
            logging.root.setLevel(default_level)

