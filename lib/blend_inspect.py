# Read-only .blend inspection. Run ONLY as:
#   blender -b --factory-startup --disable-autoexec <file.blend> --python blend_inspect.py -- <out.json>
# --disable-autoexec keeps embedded scripts and Python drivers from running; --factory-startup loads no add-ons.
# Nothing is saved back to the .blend.
import bpy, json, sys

args = sys.argv[sys.argv.index("--") + 1:]
out_path = args[0]

def safe(fn, default=None):
    try:
        return fn()
    except Exception as e:  # report instead of failing the whole inspection
        return default if default is not None else f"erro: {e}"

objects = {}
hidden = []
for o in bpy.data.objects:
    objects[o.type] = objects.get(o.type, 0) + 1
    if o.hide_viewport or o.hide_render or safe(lambda: o.hide_get(), False):
        hidden.append({"name": o.name, "type": o.type, "hide_viewport": o.hide_viewport, "hide_render": o.hide_render})

drivers = []
for coll in (bpy.data.objects, bpy.data.meshes, bpy.data.armatures, bpy.data.materials, bpy.data.shape_keys, bpy.data.node_groups, bpy.data.scenes):
    for idb in coll:
        ad = getattr(idb, "animation_data", None)
        if not ad:
            continue
        for fc in ad.drivers:
            d = fc.driver
            if d.type == "SCRIPTED":
                drivers.append({"owner": idb.name, "path": fc.data_path, "expression": d.expression[:300], "uses_python": d.use_self or any(c in d.expression for c in "()[].")})

images = []
for img in bpy.data.images:
    images.append({"name": img.name, "source": img.source, "filepath": img.filepath, "packed": bool(img.packed_file), "size": list(img.size)})

result = {
    "blender_version": bpy.app.version_string,
    "file_version": list(bpy.data.version),
    "autoexec_blocked": bpy.app.autoexec_fail,
    "autoexec_message": bpy.app.autoexec_fail_message,
    "objects": objects,
    "hidden_objects": hidden[:200],
    "meshes": len(bpy.data.meshes),
    "armatures": len(bpy.data.armatures),
    "actions": len(bpy.data.actions),
    "materials": len(bpy.data.materials),
    "node_groups": len(bpy.data.node_groups),
    "libraries": [{"name": l.name, "filepath": l.filepath} for l in bpy.data.libraries],
    "images": images,
    "packed_fonts": [f.name for f in bpy.data.fonts if f.packed_file],
    "packed_sounds": [s.name for s in bpy.data.sounds if s.packed_file],
    "texts": [{"name": t.name, "lines": len(t.lines), "registers_on_load": t.use_module, "content": t.as_string()[:200000]} for t in bpy.data.texts],
    "scripted_drivers": drivers[:200],
    "scenes": [s.name for s in bpy.data.scenes],
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(result, f)
