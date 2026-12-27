"""Ragnar.py must keep its main thread: Python refuses thread pools without it."""
import ast
import os
import signal
import subprocess
import sys
import textwrap
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _wait_loop():
    """The waiting loop as it stands in Ragnar.py."""
    with open(os.path.join(ROOT, 'Ragnar.py'), encoding='utf-8') as fh:
        source = fh.read()
    main = next(n for n in ast.parse(source).body if isinstance(n, ast.If))
    loops = [n for n in ast.walk(main) if isinstance(n, ast.For) and 'join' in ast.unparse(n)]
    assert len(loops) == 1
    return ast.unparse(loops[0])


def test_thread_pools_work_and_a_stop_signal_still_ends_it(tmp_path):
    script = textwrap.dedent('''
        import signal, sys, threading, time
        from concurrent.futures import ThreadPoolExecutor
        stop = False
        def work():
            time.sleep(0.5)
            with ThreadPoolExecutor(2) as pool:
                print('pool', list(pool.map(abs, (-1, -2))), flush=True)
            while not stop: time.sleep(0.05)
        def leave(*_a):
            global stop
            stop = True
            print('leaving', flush=True)
            sys.exit(0)
        ragnar_thread = threading.Thread(target=work); ragnar_thread.start()
        display_thread = None
        signal.signal(signal.SIGTERM, leave)
    ''') + _wait_loop() + "\n"
    path = tmp_path / 'main.py'
    path.write_text(script)
    proc = subprocess.Popen([sys.executable, str(path)], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    time.sleep(2)
    proc.send_signal(signal.SIGTERM)
    out, err = proc.communicate(timeout=10)
    assert out.split('\n')[:2] == ['pool [1, 2]', 'leaving'], out + err
    assert proc.returncode == 0
