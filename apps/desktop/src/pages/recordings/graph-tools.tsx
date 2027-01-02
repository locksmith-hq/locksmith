import type { ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { Maximize, ZoomIn, ZoomOut } from "lucide-react";

/** What both graphs have above them: what is their own, and the zoom. */
export const GraphTools = ({
  children,
  zoomIn,
  zoomOut,
  fit,
}: {
  children?: ReactNode;
  zoomIn: () => void;
  zoomOut: () => void;
  fit: () => void;
}) => (
  <div className="flex flex-wrap items-center gap-2">
    {children}
    <div className="ml-auto flex items-center gap-1">
      <Button type="button" variant="outline" size="icon-sm" aria-label="Zoom out" onClick={zoomOut}>
        <ZoomOut />
      </Button>
      <Button type="button" variant="outline" size="icon-sm" aria-label="Zoom in" onClick={zoomIn}>
        <ZoomIn />
      </Button>
      <Button type="button" variant="outline" size="sm" onClick={fit}>
        <Maximize aria-hidden="true" />
        Fit
      </Button>
    </div>
  </div>
);
