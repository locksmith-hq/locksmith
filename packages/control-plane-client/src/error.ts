// An answer that is a refusal.
import { LocksmithError, type ProblemFields } from "@locksmith/sdk";

export class ApiError extends LocksmithError {
  /**
   * `type` is the problem's type URN (`urn:locksmith:problem:<slug>`), when the API sent one. `problem` keeps the
   * rest of the API's problem (its `status` and any extra fields), so a page can tell one refusal from another.
   */
  constructor(status: number, message: string, type?: string, problem: ProblemFields = {}) {
    super(status, {
      ...problem,
      status,
      detail: message,
      ...(type ? { type } : {}),
    });
    this.name = "ApiError";
  }
}
