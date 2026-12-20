"""Regression checks for clients disconnecting while HTTP responses are sent."""
import unittest

from monitor import Handler


class InterruptedClient:
    def __init__(self, error_type, interrupt_write):
        self.error_type = error_type
        self.interrupt_write = interrupt_write
        self.writes = 0

    def write(self, data):
        self.writes += 1
        if self.writes == self.interrupt_write:
            raise self.error_type("simulated interrupted client response")
        return len(data)


def handler_with_client(error_type, interrupt_write):
    handler = Handler.__new__(Handler)
    handler.path = "/api/status"
    handler.requestline = "GET /api/status HTTP/1.1"
    handler.request_version = "HTTP/1.1"
    handler.close_connection = False
    handler.wfile = InterruptedClient(error_type, interrupt_write)
    return handler


class ResponseDisconnectTests(unittest.TestCase):
    def test_disconnected_headers_and_body_close_request_without_traceback(self):
        for error_type in (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            for interrupted_write in (1, 2):
                with self.subTest(error=error_type.__name__, interrupted_write=interrupted_write):
                    handler = handler_with_client(error_type, interrupted_write)
                    handler.send_json(200, {"status": "live"})
                    self.assertTrue(handler.close_connection)

    def test_unexpected_response_errors_are_not_suppressed(self):
        handler = handler_with_client(PermissionError, 2)
        with self.assertRaises(PermissionError):
            handler.send_json(200, {"status": "live"})


if __name__ == "__main__":
    unittest.main()
