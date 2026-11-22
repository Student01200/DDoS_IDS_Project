import numpy as np
from sklearn.metrics import (accuracy_score, precision_recall_fscore_support,
                             f1_score, confusion_matrix, classification_report)

def metrics(y_true, y_pred, *, labels):
    yt=np.asarray(y_true); yp=np.asarray(y_pred)
    yt_binary=(yt!="BENIGN").astype(int)
    yp_binary=(yp!="BENIGN").astype(int)
    p,r,f,_=precision_recall_fscore_support(yt_binary,yp_binary,average="binary",zero_division=0)
    return {
        "multiclass_accuracy":float(accuracy_score(yt,yp)),
        "multiclass_macro_f1":float(f1_score(yt,yp,labels=labels,average="macro",zero_division=0)),
        "binary_precision":float(p), "binary_recall":float(r), "binary_f1":float(f),
        "binary_confusion_matrix":confusion_matrix(yt_binary,yp_binary,labels=[0,1]).tolist(),
        "multiclass_confusion_matrix":confusion_matrix(yt,yp,labels=labels).tolist(),
        "labels":list(labels),
        "report":classification_report(yt,yp,labels=labels,output_dict=True,zero_division=0),
    }
