from PIL import Image, ImageDraw
S=256
im=Image.new("RGBA",(S,S),(0,0,0,0)); d=ImageDraw.Draw(im)
d.rounded_rectangle([8,8,S-8,S-8],radius=48,fill=(30,30,34,255))
g=(95,230,135,255); o=(255,175,70,255)
# down arrow (left)
d.rectangle([66,52,100,150],fill=g); d.polygon([(40,140),(126,140),(83,206)],fill=g)
# up arrow (right)
d.rectangle([156,106,190,204],fill=o); d.polygon([(130,116),(216,116),(173,50)],fill=o)
im.save("app.ico",sizes=[(16,16),(20,20),(24,24),(32,32),(40,40),(48,48),(64,64),(128,128),(256,256)])
im.save("app_preview.png")
