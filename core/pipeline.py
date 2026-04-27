class IncidentPipeline:
    """
    Runs a list of canonical OT events through one or more detection engines.
    Returns a flat list of all detections (alerts) fired.
    """

    def __init__(self, engines: list):
        self.engines = engines

    def run(self, events: list[dict]) -> list[dict]:
        all_detections = []

        for engine in self.engines:
            detections = engine.evaluate(events)
            all_detections.extend(detections)

        return all_detections