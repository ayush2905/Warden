/** An error the API returns to the caller as-is: status, stable code, safe message. */
export class ApiError extends Error {
  override readonly name = "ApiError";
  constructor(
    readonly status: 400 | 401 | 403 | 404 | 409 | 413 | 422 | 500 | 503,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}
