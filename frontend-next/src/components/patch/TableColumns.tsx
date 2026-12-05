/** A table head with one header cell per column title. */
import React from 'react';

interface Props {
  columns: string[];
  className: string;
  cellClassName: string;
}

const TableColumns: React.FC<Props> = ({ columns, className, cellClassName }) => (
  <thead className={className}>
    <tr>
      {columns.map((title) => (
        <th key={title} className={cellClassName}>
          {title}
        </th>
      ))}
    </tr>
  </thead>
);

export default TableColumns;
