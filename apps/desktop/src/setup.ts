import "@testing-library/jest-dom/vitest";
import "@locksmith/web-parts/test-setup";
import { cleanup, configure } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(cleanup);
// How long `findBy` and `waitFor` wait at most. One second is too short for the first page of a file on a busy runner.
configure({ asyncUtilTimeout: 10_000 });
