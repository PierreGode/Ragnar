"""The live map's track, a little at a time (WardrivingSession.get_gps_track_from).

Over Bluetooth the app used to fetch the whole track every few seconds; after
hours of driving that alone filled the link. Now it asks for what is new since
the points it holds, and checks the point before them still lines up.
"""

import types

import pytest

import wardriving


def _session(tmp_path, n=10):
    s = wardriving.WardrivingSession(str(tmp_path), session_id='t')
    for i in range(n):
        s.log_gps_track(59.0 + i / 1000, 18.0, None, None, None, None, timestamp=1000.0 + i * 5)
    return s


def _pt(i):
    return [59.0 + i / 1000, 18.0]


def test_from_zero_is_the_whole_track(tmp_path):
    s = _session(tmp_path)
    assert s.get_gps_track_from(0) == (0, None, [_pt(i) for i in range(10)])
    assert s.get_gps_track_from(0)[2] == s.get_gps_track()


def test_only_the_new_points_and_the_one_before_them(tmp_path):
    s = _session(tmp_path)
    assert s.get_gps_track_from(7) == (7, _pt(6), [_pt(7), _pt(8), _pt(9)])
    # caught up: nothing new, and the last point to check against
    assert s.get_gps_track_from(10) == (10, _pt(9), [])
    s.log_gps_track(59.5, 18.5, None, None, None, None, timestamp=2000.0)
    assert s.get_gps_track_from(10) == (10, _pt(9), [[59.5, 18.5]])


def test_more_than_the_track_holds_means_all_of_it(tmp_path):
    """The map holds another drive's track (a new drive started)."""
    s = _session(tmp_path, n=3)
    assert s.get_gps_track_from(50) == (0, None, [_pt(0), _pt(1), _pt(2)])


def test_a_point_slotted_in_earlier_shows_in_the_point_before(tmp_path):
    """A WiGLE import adds points with earlier times, so the ones after move
    along: the point before no longer matches and the map fetches it all."""
    s = _session(tmp_path)
    held_prev = s.get_gps_track_from(10)[1]
    s.log_gps_track(1.0, 2.0, None, None, None, None, timestamp=1001.0)
    start, prev, points = s.get_gps_track_from(10)
    assert start == 10 and prev != held_prev and points == [_pt(9)]


def test_an_empty_track(tmp_path):
    s = _session(tmp_path, n=0)
    assert s.get_gps_track_from(0) == (0, None, [])
    assert s.get_gps_track_from(4) == (0, None, [])


def test_the_route_answers_both_forms(tmp_path, monkeypatch):
    try:
        import webapp_modern as webapp
    except Exception as exc:  # pragma: no cover - environment-dependent
            pytest.skip(f"webapp_modern unimportable here: {exc}")
    monkeypatch.setattr(webapp.auth_mgr, "is_configured", lambda: False)
    engine = types.SimpleNamespace(session=_session(tmp_path, n=4), data_dir=str(tmp_path))
    monkeypatch.setattr(webapp, "_get_wardriving_engine", lambda: engine)
    c = webapp.app.test_client()
    # without from, the whole track as before (the web UI, older apps)
    assert c.get('/api/wardriving/track').get_json() == {'track': [_pt(i) for i in range(4)]}
    assert c.get('/api/wardriving/track?from=2').get_json() == {
        'track': [_pt(2), _pt(3)], 'from': 2, 'prev': _pt(1)}
    assert c.get('/api/wardriving/track?from=x').get_json()['from'] == 0
    engine.session = None
    assert c.get('/api/wardriving/track?from=3').get_json() == {'track': [], 'from': 0, 'prev': None}
