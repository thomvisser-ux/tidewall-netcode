/**
 * What stands on the board and flies over it, as pictures cut from two sheets and drawn by the graphics
 * card in one call: a thousand puffs of smoke cost it what one painted mortar costs a canvas.
 */

/** A picture's place on its sheet, in 0 to 1, and its size on the board. */
export interface Picture { u: number; v: number; uw: number; vh: number; w: number; h: number }

const MAX = 2400;
const FLOATS = 15;
/** Which sheet a picture is on. */
export const ATLAS = 0;
export const LAYER = 1;

const VERTEX = `#version 300 es
uniform vec2 board, shake;
layout(location=0) in vec4 rect;
layout(location=1) in vec4 part;
layout(location=2) in vec4 tint;
layout(location=3) in vec3 how;
out vec2 uv;
flat out vec4 t;
flat out vec3 k;
void main() {
  vec2 c = vec2(gl_VertexID & 1, gl_VertexID >> 1);
  vec2 p = (rect.xy + rect.zw * c + shake) / board;
  gl_Position = vec4(p.x * 2.0 - 1.0, 1.0 - p.y * 2.0, 0.0, 1.0);
  uv = part.xy + part.zw * c;
  t = tint;
  k = how;
}`;

const FRAGMENT = `#version 300 es
precision mediump float;
uniform sampler2D atlas, layer;
in highp vec2 uv;
flat in vec4 t;
flat in vec3 k;
out vec4 colour;
void main() {
  vec4 c = k.x < 0.5 ? texture(atlas, uv) : texture(layer, uv);
  c *= t.a;
  c.rgb = mix(c.rgb * t.rgb, vec3(0.031, 0.071, 0.188) * c.a, k.y);
  colour = vec4(c.rgb, c.a * k.z); // premultiplied: with no alpha of its own a picture only adds light
}`;

export class Sprites {
  /** Set when the graphics card drops the page: the renderer then paints instead. */
  lost = false;
  private readonly gl: WebGL2RenderingContext;
  private readonly canvas: HTMLCanvasElement;
  private readonly sheets: readonly WebGLTexture[];
  private readonly shake: WebGLUniformLocation | null;
  private readonly data = new Float32Array(MAX * FLOATS);
  private count = 0;

  static create(canvas: HTMLCanvasElement, width: number, height: number, atlas: HTMLCanvasElement): Sprites | null {
    const gl = canvas.getContext('webgl2', { alpha: true, premultipliedAlpha: true, antialias: false, depth: false, stencil: false, failIfMajorPerformanceCaveat: true });
    if (gl === null) return null;
    const program = gl.createProgram();
    for (const [kind, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
      const shader = gl.createShader(kind)!;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      gl.attachShader(program, shader);
    }
    gl.linkProgram(program);
    if (gl.getProgramParameter(program, gl.LINK_STATUS) !== true) {
      console.warn(`Tidewall: the sprite shader was refused, so the page paints instead.\n${gl.getAttachedShaders(program)!.map((s) => gl.getShaderInfoLog(s)).join('\n')}`);
      return null;
    }
    gl.useProgram(program);
    gl.uniform2f(gl.getUniformLocation(program, 'board'), width, height);
    return new Sprites(canvas, gl, program, atlas);
  }

  private constructor(canvas: HTMLCanvasElement, gl: WebGL2RenderingContext, program: WebGLProgram, atlas: HTMLCanvasElement) {
    [this.canvas, this.gl] = [canvas, gl];
    canvas.addEventListener('webglcontextlost', () => (this.lost = true));
    this.shake = gl.getUniformLocation(program, 'shake');
    this.sheets = ['atlas', 'layer'].map((name, unit) => {
      gl.uniform1i(gl.getUniformLocation(program, name), unit);
      const texture = gl.createTexture();
      gl.activeTexture(gl.TEXTURE0 + unit);
      gl.bindTexture(gl.TEXTURE_2D, texture);
      for (const [k, v] of [[gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE], [gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR]] as const) gl.texParameteri(gl.TEXTURE_2D, k, v);
      return texture;
    });
    gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true);
    this.setSheet(ATLAS, atlas);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, this.data.byteLength, gl.DYNAMIC_DRAW);
    for (const [i, [size, offset]] of [[4, 0], [4, 4], [4, 8], [3, 12]].entries()) {
      gl.enableVertexAttribArray(i);
      gl.vertexAttribPointer(i, size!, gl.FLOAT, false, FLOATS * 4, offset! * 4);
      gl.vertexAttribDivisor(i, 1);
    }
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
  }

  setSheet(sheet: number, image: HTMLCanvasElement): void {
    const { gl } = this;
    gl.activeTexture(gl.TEXTURE0 + sheet);
    gl.bindTexture(gl.TEXTURE_2D, this.sheets[sheet]!);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, image);
  }

  /** `dim` is how much night falls on it; `solid` 0 makes it light alone. Past the limit nothing more is drawn. */
  add(p: Picture, sheet: number, x: number, y: number, w: number, h: number, alpha: number, dim = 0, solid = 1, r = 1, g = 1, b = 1): void {
    if (this.count === MAX) return;
    const { data } = this;
    let i = this.count++ * FLOATS;
    data[i++] = x;
    data[i++] = y;
    data[i++] = w;
    data[i++] = h;
    data[i++] = p.u;
    data[i++] = p.v;
    data[i++] = p.uw;
    data[i++] = p.vh;
    data[i++] = r;
    data[i++] = g;
    data[i++] = b;
    data[i++] = alpha;
    data[i++] = sheet;
    data[i++] = dim;
    data[i] = solid;
  }

  /** Draws all that was added, in that order, and forgets it. */
  flush(width: number, height: number, shake: readonly [number, number]): void {
    const { gl, canvas } = this;
    if (canvas.width !== width || canvas.height !== height) {
      [canvas.width, canvas.height] = [width, height];
      gl.viewport(0, 0, width, height);
    }
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.uniform2f(this.shake, shake[0], shake[1]);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.data, 0, this.count * FLOATS);
    gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, this.count);
    this.count = 0;
  }
}
