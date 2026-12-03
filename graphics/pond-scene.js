// Scene based on Three.js Water. Panorama and upstream license: assets/pond-licenses.txt.
import * as T from 'three';
import { Water } from 'three/addons/objects/Water.js';

const skyLookup = `
vec3 panorama(vec3 dir) {
  return texture2D(skyMap, vec2(atan(dir.z, dir.x) / 6.2831853 + .5,
    asin(clamp(dir.y, -1., 1.)) / 3.14159265 + .5)).rgb;
}`;

const swell = `
uniform vec4 touches[4];
float swell(vec2 p, float t) {
  float displacement = .17*sin(dot(p, vec2(.34,.51)) - t*1.49)
       + .08*sin(dot(p, vec2(-.54,.87)) - t*1.8)
       + .035*sin(dot(p, vec2(.94,1.48)) - t*2.32);
  for(int i=0;i<4;i++){
    float age=t-touches[i].z;
    float d=length(p-touches[i].xy);
    float front=d-2.1*age;
    displacement+=touches[i].w*exp(-3.*front*front-1.5*max(age,0.))*sin(9.*front);
  }
  return displacement;
}`;

export async function startOcean(pond, bubbles, reduced) {
  const surface = pond.querySelector('.pond-surface');
  const canvas = document.createElement('canvas');
  const renderer = new T.WebGLRenderer({canvas, antialias:false, powerPreference:'low-power'});
  const loader = new T.TextureLoader();
  const asset = name => new URL('assets/' + name, import.meta.url).href;
  let skyMap, normals;
  try {
    [skyMap, normals] = await Promise.all([
      loader.loadAsync(asset('pond-sky.webp')), loader.loadAsync(asset('pond-slopes.png'))
    ]);
  } catch (error) { renderer.dispose(); throw error; }
  skyMap.colorSpace = T.SRGBColorSpace;
  skyMap.wrapS = normals.wrapS = normals.wrapT = T.RepeatWrapping;
  const sunAzimuth = .706;
  const sun = new T.Vector3(Math.cos(sunAzimuth), .087, Math.sin(sunAzimuth)).normalize();
  const scene = new T.Scene(), camera = new T.PerspectiveCamera(47, 1, .15, 1200);
  camera.position.set(0, 3.2, 0);

  const sky = new T.Mesh(new T.SphereGeometry(900, 32, 16), new T.ShaderMaterial({
    side:T.BackSide, depthWrite:false, uniforms:{skyMap:{value:skyMap}},
    vertexShader:`varying vec3 ray; void main(){ray=position;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
    fragmentShader:`uniform sampler2D skyMap; varying vec3 ray;` + skyLookup + `
      void main(){gl_FragColor=vec4(panorama(normalize(ray)),1.);
      #include <colorspace_fragment>
      }`
  }));
  scene.add(sky);
  // Spend vertices on nearby swells; distant water occupies only a few pixels.
  const grid = new T.PlaneGeometry(2,2,160,160);
  const vertices = grid.attributes.position;
  const spread = v => v * (13 + 202 * Math.abs(v));
  for (let i=0; i<vertices.count; i++) {
    vertices.setXY(i, spread(vertices.getX(i)), spread(vertices.getY(i)));
  }
  const water = new Water(grid, {
    textureWidth:512, textureHeight:512, waterNormals:normals, sunDirection:sun,
    sunColor:0xffe0ad, waterColor:0x165063, distortionScale:2.7
  });
  water.rotation.x = -Math.PI / 2;
  const mat = water.material;
  mat.uniforms.size.value = 9;
  mat.uniforms.touches = {value:Array.from({length:4},()=>new T.Vector4())};
  mat.vertexShader = mat.vertexShader.replace('void main() {', swell + `
    void main() {
      vec3 displaced = position;
      displaced.z += swell(vec2(position.x,-position.y), time);
    `).replaceAll('vec4( position, 1.0 )','vec4( displaced, 1.0 )');
  mat.fragmentShader = mat.fragmentShader.replace('void main() {', swell + '\nvoid main() {')
    .replace('vec3 diffuseLight =', `
      vec2 p = worldPosition.xz;
      float center = swell(p,time);
      surfaceNormal = normalize(surfaceNormal + vec3(
        (center-swell(p+vec2(.05,0.),time))/.05, 0.,
        (center-swell(p+vec2(0.,.05),time))/.05));
      vec3 diffuseLight =`);
  scene.add(water);

  // Overlay spheres use the same photographed sky as the water; the film's
  // optical thickness varies around each sphere and across a moving film.
  const overlay = new T.Scene(), ortho = new T.OrthographicCamera(0,1,1,0,.1,500);
  ortho.position.z = 240;
  const geometry = new T.SphereGeometry(1,48,32);
  const spheres = bubbles.map((b, i) => {
    const material = new T.ShaderMaterial({
      transparent:true, depthWrite:false,
      uniforms:{skyMap:{value:skyMap}, clock:{value:0}, seed:{value:i*1.87+.6}},
      vertexShader:`varying vec3 n; void main(){n=normal;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
      fragmentShader:`uniform sampler2D skyMap; uniform float seed,clock; varying vec3 n;
        ` + skyLookup + `
        void main(){
          vec3 N=normalize(n);
          float rim=pow(1.-max(0.,N.z),.64);
          vec3 R=reflect(vec3(0.,0.,-1.),N);
          float angle=seed*.34+clock*.055;
          R.xz=mat2(cos(angle),sin(angle),-sin(angle),cos(angle))*R.xz;
          vec3 sky=panorama(normalize(R));
          float flow=sin(N.y*5.+1.6*sin(N.x*3.+clock*.17+seed)+N.z*2.);
          float thickness=375.+58.*flow+58.*sin(seed+N.x*2.-clock*.13)
            +13.*sin(9.*N.y+3.*flow+seed);
          vec3 film=.5+.5*cos(12.56637*1.33*thickness*sqrt(.44+.56*N.z*N.z)/vec3(650.,530.,460.));
          vec3 color=mix(sky*.40,film*(.28+.9*sky),.38+.52*rim);
          float lip=pow(1.-max(0.,N.z),3.);
          color+=vec3(.56,.70,.73)*lip;
          float gloss=exp(-90.*pow(N.x+.34,2.)-400.*pow(N.y-.70-.12*N.x,2.));
          color+=vec3(1.,.95,.9)*gloss;
          gl_FragColor=vec4(color,.23+.65*rim+.15*gloss+.06*abs(flow));
          #include <colorspace_fragment>
        }`
    });
    const sphere = new T.Mesh(geometry,material);
    overlay.add(sphere);
    return sphere;
  });
  renderer.autoClear=false;
  let raf=0, last=-1, t=0, visible=true, slowFrames=0, recorded=false;
  function draw(now) {
    raf=0;
    if (!visible || document.hidden || recorded) return;
    if (last >= 0 && now-last > 140 && now-last < 3000 && !reduced.matches) slowFrames++;
    else if (now-last>=32) slowFrames=0;
    if (slowFrames >= 7) {
      recorded=true;
      pond.classList.remove('ocean-ready');
      pond.dispatchEvent(new Event('ocean-lost'));
      renderer.dispose();
      return;
    }
    if (now-last >= 32 || last < 0 || reduced.matches) {
      if (last>=0 && !reduced.matches) t+=Math.min((now-last)/1000,.1);
      last=now;
      mat.uniforms.time.value=t;
      renderer.clear();
      renderer.render(scene,camera);
      renderer.clearDepth();
      bubbles.forEach((b,i)=>{
        const mesh=spheres[i];
        mesh.position.set(b.x,ortho.top-b.y,0);
        mesh.scale.setScalar(b.radius);
        mesh.visible=!b.link.classList.contains('is-burst');
        mesh.material.uniforms.clock.value=t+b.x*.009;
      });
      renderer.render(overlay,ortho);
      pond.classList.add('ocean-ready');
    }
    if (!reduced.matches) invalidate();
  }
  function invalidate(){ if (!recorded && !raf && visible && !document.hidden) raf=requestAnimationFrame(draw); }
  function resize(){
    const w=surface.clientWidth, h=surface.clientHeight;
    if (!w || !h) return;
    renderer.setPixelRatio(Math.min(devicePixelRatio,1.4,Math.sqrt(1280000/(w*h))));
    renderer.setSize(w,h,false);
    camera.aspect=w/h;
    const heading=sunAzimuth+.14*Math.min(camera.aspect,1.8);
    camera.lookAt(Math.cos(heading),camera.position.y-.29,Math.sin(heading));
    camera.updateProjectionMatrix();
    ortho.right=w; ortho.top=h; ortho.updateProjectionMatrix();
    invalidate();
  }
  surface.append(canvas);
  new ResizeObserver(resize).observe(surface);
  new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;invalidate();}).observe(pond);
  canvas.addEventListener('webglcontextlost',()=>{visible=false;pond.classList.remove('ocean-ready');pond.dispatchEvent(new Event('ocean-lost'));});
  canvas.addEventListener('webglcontextrestored',()=>{visible=true;invalidate();requestAnimationFrame(()=>pond.dispatchEvent(new Event('ocean-restored')));});
  document.addEventListener('visibilitychange',invalidate);
  reduced.addEventListener('change',invalidate);
  resize();
  const ray = new T.Raycaster(), plane = new T.Plane(new T.Vector3(0,1,0),0);
  let ringIndex = 0;
  function disturb(x,y,strength) {
    ray.setFromCamera(new T.Vector2(2*x/ortho.right-1,1-2*y/ortho.top),camera);
    const hit = ray.ray.intersectPlane(plane,new T.Vector3());
    if (!hit || hit.length()>90) return;
    mat.uniforms.touches.value[ringIndex].set(hit.x,hit.z,t,strength);
    ringIndex=(ringIndex+1)%4;
    invalidate();
  }
  return {invalidate, disturb};
}
