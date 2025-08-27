import { getDeviceSbom } from "~/requests";
import type { Route } from "./+types/home";
import { getJwtFromRequest } from "~/server/authServerHelpers";
import ReactDiffViewer from 'react-diff-viewer-continued';
import {
  Card,
  CardHeader,
  CardTitle,
  CardContent
} from "~/components/ui/card"

export function meta({ }: Route.MetaArgs) {
  return [
    { title: "Compare - IoTrace" },
    { name: "description", content: "Compare Sbom" },
  ];
}

export async function loader({ request, params }: Route.LoaderArgs) {
  const token = getJwtFromRequest(request);
  // Check param deviceId validity, should be a valid MongoDB ObjectId
  if (!params.sbomId || !/^[a-f\d]{24}$/i.test(params.sbomId)) {
    throw new Response("Invalid sbom ID", { status: 400 });
  }
  const selectedSbom = await getDeviceSbom(params.sbomId, token);
  if (selectedSbom && selectedSbom.success) {
    let history = selectedSbom.data.history;
    let idx = history.findIndex((sbom) => sbom._id.toString() === params.sbomId.toString());
    if (idx >= 0 && idx < history.length - 1) {
      let previousId = history[idx + 1]._id;
      let previousSbom = await getDeviceSbom(previousId.toString(), token);
      if (previousSbom && previousSbom.success) {
        return { selected: selectedSbom.data, previous: previousSbom.data };
      } else {
        throw new Response("Failed to fetch previous sbom", { status: 500 });
      }
    } else {
      throw new Response("No previous sbom to compare", { status: 400 });
    }
  } else {
    throw new Response("Failed to fetch selected sbom", { status: 500 });
  }
}

function fmtDate(iso?: string | Date) {
  if (!iso) return "-";
  try {
    const d = typeof iso === "string" ? new Date(iso) : iso;
    return d.toLocaleString();
  } catch {
    return String(iso);
  }
}

export default function Compare({
  loaderData,
}: Route.ComponentProps) {
  const { selected, previous } = loaderData;
  return (
    <div className="flex flex-col items-center p-4">
      <h1 className="text-2xl font-bold mb-4">SBOM differences: {selected.sbom.deviceId}</h1>

      <div className="w-full mt-4">
        <Card className="w-full mt-5">
          <CardHeader>
            <CardTitle className="text-xl font-semibold">
              Comparing <strong>{selected.sbom.sbom.specVersion}</strong> ({fmtDate(selected.sbom.receivedAt)}) with previous <strong>{previous.sbom.sbom.specVersion}</strong> ({fmtDate(previous.sbom.receivedAt)})
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ReactDiffViewer
              leftTitle={`Previous SBOM (${fmtDate(previous.sbom.receivedAt)})`}
              rightTitle={`Selected SBOM (${fmtDate(selected.sbom.receivedAt)})`}
              oldValue={JSON.stringify(previous.sbom, null, 2)}
              newValue={JSON.stringify(selected.sbom, null, 2)}
              splitView={true}
            />
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
