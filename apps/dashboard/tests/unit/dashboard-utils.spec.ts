import { expect, test } from "@playwright/test";
import { chartPolyline, formatBytes, percentage } from "../../app/dashboard-utils";

test.describe("dashboard metric formatting", () => {
  test("formats byte values at unit boundaries", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(1024 * 1024)).toBe("1.0 MB");
  });

  test("returns safe percentages for empty and out-of-range values", () => {
    expect(percentage(0, 0)).toBe(0);
    expect(percentage(-10, 100)).toBe(0);
    expect(percentage(150, 100)).toBe(100);
    expect(percentage(25, 100)).toBe(25);
  });

  test("maps chart samples into a bounded SVG polyline", () => {
    expect(chartPolyline([])).toBe("");
    expect(chartPolyline([25])).toBe("50,75");
    expect(chartPolyline([-5, 50, 105])).toBe("0,100 50,50 100,0");
  });
});
