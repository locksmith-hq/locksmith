import "@testing-library/jest-dom/vitest";
import "@locksmith/web-parts/test-setup";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(cleanup);
