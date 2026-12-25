"""Render a static preview from the generated sample JSON. Optional: pip install matplotlib."""
import json
from pathlib import Path
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
metrics = json.loads((HERE / "sample_report.json").read_text())
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 12})
fig = plt.figure(figsize=(11, 6), facecolor="#f2f5fa", dpi=120)
fig.text(.055,.92,"GRC Compliance Gap Analyzer",fontsize=23,weight="bold",color="#17385d")
fig.text(.055,.875, f"Educational control-status assessment  |  Sample as of {metrics['as_of']}",color="#50627b",fontsize=11)
fig.text(.055,.765,f"{metrics['score']:.1f}%",fontsize=33,weight="bold",color="#bd7b08")
fig.text(.055,.724,"Weighted status score",fontsize=10,color="#50627b")
fig.text(.40,.765,str(metrics["total"]),fontsize=33,weight="bold",color="#17385d")
fig.text(.40,.724,"Controls assessed",fontsize=10,color="#50627b")
fig.text(.70,.765,str(len(metrics["gaps"])),fontsize=33,weight="bold",color="#a33634")
fig.text(.70,.724,"Open gaps",fontsize=10,color="#50627b")
ax = fig.add_axes([.055,.13,.40,.48], facecolor="#f2f5fa")
counts = [metrics["implemented"], metrics["partial"], metrics["not_implemented"]]
colors=["#1a8a62","#dbad37","#cc554f"]
ax.pie(counts,startangle=90,colors=colors,wedgeprops={"width":.38,"edgecolor":"#f2f5fa"})
ax.text(0,0,str(metrics["total"]),ha="center",va="center",fontsize=24,weight="bold",color="#17385d")
ax.set_title("Control status",loc="left",pad=9,weight="bold",color="#17385d")
ax.legend([f"Implemented: {counts[0]}", f"Partial: {counts[1]}",f"Not implemented: {counts[2]}"],loc="lower center",bbox_to_anchor=(.5,-.2),ncol=1,frameon=False,fontsize=10)
ax2 = fig.add_axes([.54,.19,.40,.4],facecolor="#f2f5fa")
frameworks=metrics["frameworks"]
names=list(frameworks);scores=[frameworks[n]["score"] for n in names]
bars=ax2.barh(names,scores,color="#356a99",height=.42)
for bar,score in zip(bars,scores): ax2.text(score+2,bar.get_y()+bar.get_height()/2,f"{score:.1f}%",va="center",color="#17385d",weight="bold")
ax2.set_xlim(0,110);ax2.set_xticks([0,25,50,75,100],labels=["0%","25%","50%","75%","100%"])
ax2.tick_params(axis="both",length=0,labelsize=10);ax2.set_axisbelow(True);ax2.grid(axis="x",color="#d9e2ed")
for spine in ax2.spines.values():spine.set_visible(False)
ax2.invert_yaxis();ax2.set_title("Score by framework",loc="left",pad=10,weight="bold",color="#17385d")
fig.text(.055,.025,"Status-based heuristic, not an audit opinion or certification result.",color="#50627b",fontsize=10)
fig.savefig(HERE / "sample_preview.png",dpi=120,facecolor=fig.get_facecolor())
