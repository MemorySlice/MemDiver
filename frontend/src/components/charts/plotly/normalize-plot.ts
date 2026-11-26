/**
 * Build the shared Plotly component from the basic distribution.
 *
 * Resolve the CommonJS default export before passing the distribution
 * to the React factory. This bundle supplies the chart trace types
 * used here.
 */
import createPlotlyComponentModule from "react-plotly.js/factory";
import PlotlyModule from "plotly.js-basic-dist-min";

/** Unwrap a CJS module's `.default` when the interop layer leaves it wrapped. */
const cjsDefault = <T>(m: T): T => (m as unknown as { default?: T }).default ?? m;

const createPlotlyComponent = cjsDefault(createPlotlyComponentModule);
const Plotly = cjsDefault(PlotlyModule);

export const Plot = createPlotlyComponent(Plotly);
