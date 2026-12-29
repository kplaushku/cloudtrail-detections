from importlib.metadata import requires


def test_runtime_needs_nothing_but_the_standard_library():
    unconditional = [r for r in requires("cloudtrail-detections") if "extra ==" not in r]
    assert unconditional == []
