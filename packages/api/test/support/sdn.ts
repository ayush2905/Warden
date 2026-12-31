/** A synthetic SDN.XML in OFAC's real layout (checked against the list of 18 December 2026). */
export const fakeAddress = (i: number) => `0x${(0xabc0000 + i).toString(16).padStart(40, "0")}`;

export interface SdnOptions {
  records?: number;
  /** Extra `0x` addresses, each with a currency label. */
  listed?: readonly { label: string; address: string }[];
  /** How many generated ETH addresses to include. */
  addresses?: number;
  published?: string;
  statedRecords?: number;
  remark?: string;
}

export function sdnXml(options: SdnOptions = {}): string {
  const records = options.records ?? 1_200;
  const ids = [...Array.from({ length: options.addresses ?? 60 }, (_, i) => ({ label: "ETH", address: fakeAddress(i) })), ...(options.listed ?? [])];
  const entries = Array.from({ length: records }, (_, i) => {
    const id = ids[i];
    const idList =
      id === undefined
        ? ""
        : `\n    <idList>\n      <id>\n        <uid>${String(i)}</uid>\n        <idType>Digital Currency Address - ${id.label}</idType>\n        <idNumber>${id.address}</idNumber>\n      </id>\n    </idList>`;
    return `  <sdnEntry>\n    <uid>${String(i)}</uid>\n    <lastName>ENTITY ${String(i)}</lastName>${i === 0 && options.remark !== undefined ? `\n    <remarks>${options.remark}</remarks>` : ""}${idList}\n  </sdnEntry>`;
  });
  return `<?xml version="1.0" standalone="yes"?>
<sdnList xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML">
  <publshInformation>
    <Publish_Date>${options.published ?? "12/18/2026"}</Publish_Date>
    <Record_Count>${String(options.statedRecords ?? records)}</Record_Count>
  </publshInformation>
${entries.join("\n")}
</sdnList>`;
}
