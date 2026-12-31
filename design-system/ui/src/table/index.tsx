import * as React from "react";
import { cn } from "cn";
import { ColumnsContext, ResizeHandle, useColumns } from "./resize";

export interface TableProps extends React.ComponentProps<"table"> {
  /**
   * Lets the user change how wide the columns are, by their edges in the header. The widths are kept on this computer
   * under this name, so give each table its own. A double click on an edge brings back the widths the table has by itself.
   */
  resizable?: string;
}

function Table({ className, resizable, ...props }: TableProps) {
  const box = React.useRef<HTMLDivElement>(null);
  const columns = useColumns(box, resizable);
  return (
    <ColumnsContext.Provider value={columns}>
      <div ref={box} data-slot="table-container" className="relative w-full overflow-x-auto">
        <table data-slot="table" className={cn("w-full caption-bottom", className)} {...props} />
      </div>
    </ColumnsContext.Provider>
  );
}

function TableHeader({ className, ...props }: React.ComponentProps<"thead">) {
  return <thead data-slot="table-header" className={cn("[&_tr]:border-b", className)} {...props} />;
}

function TableBody({ className, ...props }: React.ComponentProps<"tbody">) {
  return <tbody data-slot="table-body" className={cn("[&_tr:last-child]:border-0", className)} {...props} />;
}

function TableFooter({ className, ...props }: React.ComponentProps<"tfoot">) {
  return (
    <tfoot
      data-slot="table-footer"
      className={cn("border-t bg-muted/50 font-medium [&>tr]:last:border-b-0", className)}
      {...props}
    />
  );
}

function TableRow({ className, ...props }: React.ComponentProps<"tr">) {
  return <tr data-slot="table-row" className={cn("border-b has-aria-expanded:bg-muted/50", className)} {...props} />;
}

export interface TableHeadProps extends React.ComponentProps<"th"> {
  /** Whether the column takes part when the table is `resizable`. Turn it off for a column of checkboxes or buttons. */
  resizes?: boolean;
}

function TableHead({ className, resizes = true, children, ...props }: TableHeadProps) {
  const on = React.useContext(ColumnsContext) !== null && resizes;
  // The edge is no part of the column's name.
  const name = React.useId();
  return (
    <th
      data-slot="table-head"
      data-resize={on ? "" : undefined}
      aria-labelledby={on ? name : undefined}
      className={cn("text-left align-middle whitespace-nowrap", className)}
      {...props}
    >
      {on ? (
        <>
          <span id={name} data-slot="table-head-label">
            {children}
          </span>
          <ResizeHandle of={name} />
        </>
      ) : (
        children
      )}
    </th>
  );
}

function TableCell({ className, ...props }: React.ComponentProps<"td">) {
  return <td data-slot="table-cell" className={cn("align-middle whitespace-nowrap", className)} {...props} />;
}

function TableCaption({ className, ...props }: React.ComponentProps<"caption">) {
  return (
    <caption data-slot="table-caption" className={cn("mt-4 text-sm text-muted-foreground", className)} {...props} />
  );
}

export { Table, TableHeader, TableBody, TableFooter, TableHead, TableRow, TableCell, TableCaption };
