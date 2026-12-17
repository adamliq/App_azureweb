// Shaders of the WebGL2 scatter (render worker). Points are GL_POINTS sprites: a disc with an
// optional dark outline (anomalies) and an optional translucent halo pass (emerging groups).
export const VERT = `#version 300 es
precision highp float;
in vec2 a_pos;
in vec4 a_color;
in float a_size;
in float a_flags;
uniform vec2 u_scale;
uniform vec2 u_offset;
uniform float u_dpr;
uniform int u_pass;          // 0 halo, 1 points
out vec4 v_color;
out float v_outline;
out float v_size;
void main() {
  int f = int(a_flags + 0.5);
  bool halo = (f & 2) != 0;
  if (u_pass == 0 && !halo) { gl_Position = vec4(2.0, 2.0, 0.0, 1.0); gl_PointSize = 0.0; return; }
  gl_Position = vec4(a_pos * u_scale + u_offset, 0.0, 1.0);
  float s = a_size * u_dpr * (u_pass == 0 ? 2.6 : 1.0);
  gl_PointSize = s;
  v_size = s;
  v_color = u_pass == 0 ? vec4(a_color.rgb, 0.22) : a_color;
  v_outline = (u_pass == 1 && (f & 1) != 0) ? 1.0 : 0.0;
}`;

export const FRAG = `#version 300 es
precision mediump float;
in vec4 v_color;
in float v_outline;
in float v_size;
uniform vec4 u_outline;
out vec4 o;
void main() {
  vec2 p = gl_PointCoord * 2.0 - 1.0;
  float r = length(p);
  if (r > 1.0) discard;
  if (v_outline > 0.5 && r > 1.0 - 3.0 / max(v_size, 3.0)) { o = u_outline; return; }
  o = v_color;
}`;
