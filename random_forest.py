#-----------------
#Livrable 3 
#-----------------

# Étape 1 : charger le fichier csv et le parcourir---------------------------------------------------

df = pd.read_csv("network_traffic.csv")

#print(f"Nombre de lignes et colonnes :{df.shape}")       
#print(f"Noms des colones : {df.columns}")     
#print(f"Les cinq premières lignes : {df.head()}")      
#print(df["label"].value_counts())  # combien de "normal", "attaque", etc.

#Étape 2 : préparer les données------------------------------------------------------------------

# On sépare les features (ce qu'on observe) du label (ce qu'on veut prédire)
FEATURES = ["packet_count", "byte_count", "duration", "packets_per_second", "bytes_per_second"]

X = df[FEATURES]   # le tableau de features
y = df["label"]    # la colonne qu'on veut prédire

#print(X.shape)  
#print(y.shape)  

#Étape 3 : Éncoder les labels------------------------------------------------------------------

le = LabelEncoder()
y = le.fit_transform(y)

#print(y)

#Étape 4 : Séparer les données en Train/Test avec 30% pour le test----------------------------------

X_train, X_test, y_train, y_test = train_test_split( X, y, test_size=0.30,  
    random_state=42  # pour avoir le même résultat à chaque fois
)

#Étape 5 : Entrainer le Random Forest-----------------------------------------------------------


model = RandomForestClassifier(
    n_estimators=100,   #Nombre d'arbres dans la forêt
    max_depth=None,     #limite pour le nombre de questions que les arbres peuvent poser 
    random_state=42     #Le aléatoire reste le même 
)

model.fit(X_train, y_train)  

print("Entrainement fini")

#-----------------
#Livrable 4
#----------------

#Étape 6 : faire des préiction et évaluer le modèle----------------------------------------------------

y_pred = model.predict(X_test)  # le modèle prédit sur les données de test

print(f" Accuracy : {accuracy_score(y_test, y_pred)}") # % de bonnes réponses
print(f" Matrice de confusion : {confusion_matrix(y_test, y_pred)}")     # matrice de confusion
print(classification_report(y_test, y_pred)) # precision, recall, f1-score, support 


#Étape 7 : Sauvgarder le modèle-------------------------------------------------------------------------

joblib.dump(model, "random_forest_model.pkl")
joblib.dump(le, "label_encoder.pkl")








print("Modèle sauvegardé !") 