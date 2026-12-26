// Errors raised by the storage layer. `expose` marks messages that are safe to return to a client.
export function httpError(status, message) {
  const error = Error(message);
  error.status = status;
  error.expose = true;
  return error;
}

// Wraps an async Express handler so rejections reach the error middleware.
export const asyncRoute = handler => (req, res, next) =>
  Promise.resolve(handler(req, res, next)).catch(next);
