"use strict";
for (const id of ["tell", "prices"]) $(id).onclick = () => vs.postMessage({ do: id });
