export class HttpError extends Error {
  constructor(status, detail, headers = {}) {
    super(typeof detail === 'string' ? detail : 'Request validation failed');
    this.status = status;
    this.detail = detail;
    this.headers = headers;
  }
}

export function validateSchema(schema, payload) {
  const result = schema.safeParse(payload);
  if (!result.success) {
    const details = result.error.issues.map((issue) => ({
      loc: issue.path,
      msg: issue.message,
      type: issue.code,
    }));
    throw new HttpError(422, details);
  }
  return result.data;
}

export function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}
