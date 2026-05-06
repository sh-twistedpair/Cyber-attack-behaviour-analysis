#=====================/G3_PFDA Assignment/========================

#Group 3 members:

#Clairine Allegra Muliono TP080008 
#Aimen Rizwan TP085047 
#Afnan Saleh Ahmed Al-Khawlani TP085536 
#Muhammad Aayan Ul Haq TP085049 

#======================================================


#Clairine Allegra Muliono TP080008

#O1: Identify the relationship between network protocols and attack occurrence. 
  #Analysis 1-1: Which protocols are most used for attacks? 
  #Analysis 1-2: Which protocol category has higher attack rates? 
  
#O2: Identify if certain protocols are used to perform specific attack types. 
  #Analysis 2-1: Are specific attack types more efficient on certain protocols? 

#==============/libraries/==============
library(dplyr)
library(ggplot2)

#==============/load data set/==============
network_data <- read.csv("/5. UNSW_NB15.csv") ##INSERT PATH HERE

summary(network_data) 
sum(is.na(network_data))
str(network_data)

View(network_data)

#==============/data preparation/==============
unique(network_data$proto) # no duplicates, no missing value
unique(network_data$attack_cat) # already consistent with file descriptor

#data type is checked from str, both fields are chr

#handle categorical entries for prototype
network_data <- network_data[!network_data$proto %in% c("zero", "any"), ]
#drops rows with 'zero' and 'any', as it not clear and does not give any significant meaning.

network_data <- network_data %>%
  mutate(proto = case_when(
    proto == "sccopmce" ~ "sscopmce",
    proto == "ipx-n-ip" ~ "ipx-in-ip",
    proto == "ipnip" ~ "ipip", 
    proto == "ipv6-no" ~ "ipv6-nonxt",
    TRUE ~ proto  
  ))
#rename misspellings

atkcat_label_check <- network_data %>% group_by(attack_cat,label) %>% summarise(count = n(), .groups = "drop_last")  #extra measure to test consistency between attack category and label.

#==============/EDA/==============
#create new field for protocol category

common_proto <- c(
  "ospf", "igmp", "rtp", "ipv6-frag", "ipv6-route", "rsvp", "eigrp", "pgm", "fc", "pipe", "ipcomp",
  "ipv6-nonxt", "ipv6-opts", "sctp", "pim", "vrrp", "stp", "l2tp", "srp", "isis", "ptp", "sps",
  "ipip", "encap", "ifmp", "ipv6", "gre", "ip", "tcf", "tcp", "udp", "arp", "icmp")

niche_proto <- c(
  "pnni", "sep", "mobile", "narp", "snp", "ipcv", "br-sat-mon", "sscopmce", "qnx", "scps", "etherip",
  "aris", "compaq-peer", "iatp", "sm", "smp", "fire", "crtp", "skip", "larp", "micp", "tp++", "a/n",
  "i-nlsp", "ipx-in-ip", "sdrp", "tlsp", "mhrp", "ippc", "visa", "secure-vmtp", "uti", "vines",
  "crudp", "iplt", "st2", "argus", "emcon", "prm", "trunk-1", "trunk-2", "cbt", "iso-tp4")

obsolete_proto <- c(
  "ddp", "cftp", "wsn", "pvp", "wb-expak", "mtp", "pri-enc", "sat-mon", "cphb", "sun-nd", "iso-ip",
  "xtp", "il", "unas", "mfe-nsp", "3pc", "bna", "swipe", "kryptolan", "cpnx", "wb-mon", "vmtp", "ib",
  "dgp", "ax.25", "gmtp", "idpr-cmtp", "rvd", "sat-expak", "ttp", "nsfnet-igp", "sprite-rpc",
  "aes-sp3-d", "merit-inp", "idpr", "ddx", "ggp", "bbn-rcc", "egp", "igp", "nvp", "pup", "xnet",
  "chaos", "mux", "dcn", "hmp", "xns-idp", "leaf-1", "leaf-2", "rdp", "irtp", "netblt", "idrp")

network_data$proto_cat <- case_when(
  network_data$proto %in% common_proto ~ "common",
  network_data$proto %in% niche_proto ~ "niche",
  network_data$proto %in% obsolete_proto ~ "obsolete")



#==============/Statistics Analysis/==============
#1. shows total use of each protocol, the amount of attacks, and the rate of attack.
proto_attack_rate <-network_data %>% group_by(proto) %>%
  summarise(total = n(),attacks = sum(label == 1),
            attack_rate = (attacks / total) * 100
  ) %>%
  arrange(desc(attack_rate))

protocat_attack_rate<-network_data %>% group_by(proto_cat) %>% 
  summarise( total = n(), attacks = sum(label == 1),
             attack_rate = (attacks / total) * 100
  ) %>% 
  arrange(desc(attack_rate)) 

View(proto_attack_rate)
View(protocat_attack_rate)

#2. shows percentage of attack type per protocol.
proto_atkcat_proportion <- network_data %>% filter(attack_cat != "Normal") %>%
  group_by(proto, attack_cat) %>%
  summarise(count = n(), .groups = "drop_last") %>%
  mutate(proportion = round(count / sum(count) * 100,1)) %>%
  ungroup()

protocat_atkcat_proportion <- network_data %>% filter(attack_cat != "Normal") %>% 
  group_by(proto_cat, attack_cat) %>% 
  summarise(count = n(), .groups = "drop_last") %>% 
  mutate(proportion = round(count / sum(count) * 100,1)) %>% 
  ungroup() 

View(proto_atkcat_proportion)
View(protocat_atkcat_proportion)  


#==============/Chart/Graphs/==============
#1.
ggplot(proto_attack_rate, aes(x = reorder(proto, attack_rate), y = attack_rate))+
  geom_col(fill = "steelblue")+
  labs(x = "Protocol",y = "Attack Rate (%)",title = "Attack Rate by Protocol")+
  theme(axis.text.x = element_text(angle = 90, hjust=1))

ggplot(protocat_attack_rate, aes(x = reorder(proto_cat, attack_rate), y = attack_rate))+
  geom_col(fill = "steelblue")+
  labs(x = "Protocol Category",y = "Attack Rate (%)",title = "Attack Rate by Protocol Category")

#2.

ggplot(proto_atkcat_proportion, aes(x = proto, y = attack_cat, fill = proportion))+
  geom_tile() + scale_fill_gradient(low = "darkseagreen1", high = "steelblue")+
  labs(title="Proportion of Attack Category by Protocol",x="Protocol",y="Attack Category",fill="Proportion (%)")+
  theme_light() + theme(axis.text.x = element_text(angle = 90, hjust=1))

#extra plot by protocol category
ggplot(protocat_atkcat_proportion, aes(x = proto_cat, y = attack_cat, fill = proportion))+
  geom_tile() + scale_fill_gradient(low = "darkseagreen1", high = "steelblue")+
  labs(title="Proportion of Attack by Protocol Category",x="Protocol Category",y="Attack Category",fill="Proportion (%)")+
  theme_light()


#==============/Hypothesis Testing/==============
o1_chitest <- chisq.test(table(network_data$proto_cat, network_data$label),simulate.p.value=TRUE,B=10000)
o1_chitest

o2_chitest <- chisq.test(table(network_data$proto, network_data$attack_cat), simulate.p.value=TRUE,B=10000)
o2_chitest
#==============/END/==============


#Aimen Rizwan TP085047 

# Objective 1: Check if spkts differs between normal and attack traffic.
# Objective 2: Check if sbytes differs between normal and attack traffic.
# ---------------------------------------------------------

library(dplyr)
library(ggplot2)

# 1. Import dataset and select only the columns I need

# Load the dataset


# Keep only the columns I need for my part
data_subset2 <- network_data %>%
  select(spkts, sbytes, label)

# Open the subset in a diff tab to see how the table looks
View(data_subset2)

# 2. Data Preparation

# 3.2.1 Cheking and Handling Missing Values
# This shows if any cleaning or imputation is needed.
sapply(data_subset2, function(x) sum(is.na(x)))

# 3.2.2 Check and Handling Outliers
# This boxplot helps me see if attack and normal traffic behave differently.
boxplot(spkts ~ label, data = data_subset2,
        main = "spkts by label",
        xlab = "Label (0 = Normal, 1 = Attack)",
        ylab = "spkts")

# 3.2.3 Data type checking
# spkts, sbytes should be numeric and label should be integer.
str(data_subset2)
sapply(data_subset2, class)

# 3.2.4 Handle Inconsistent Categorical Entries 
# check whether the label column only contains 0 and 1
table(data_subset2$label)

# 3.2.5 Check for Negative or Zero Values 
summary(data_subset2[, c("spkts", "sbytes")])

# 3.2.6 Normalize or Scale Data
ggplot(data_subset2, aes(x = factor(label), y = sbytes + 1)) +
  geom_boxplot(fill = "white", color = "black") +
  scale_y_log10() +
  labs(title = "sbytes by label (log scale)",
       x = "Label (0 = Normal, 1 = Attack)",
       y = "sbytes (log10 scale)")

# 3.2.7 Final validation check
summary(data_subset2)
str(data_subset2)
any(is.na(data_subset2))

# 3. Exploratory Data Analysis

# 3.3.1 Summary Statistics 
summary_stats <- data_subset2 %>%
  group_by(label) %>%
  summarise(
    mean_spkts   = mean(spkts),
    median_spkts = median(spkts),
    mean_sbytes  = mean(sbytes),
    median_sbytes = median(sbytes)
  )
summary_stats  

# Objective 1 - spkts Finding
obj1 <- data_subset2 %>%
  group_by(label) %>%
  summarise(
    mean_spkts = mean(spkts),
    median_spkts = median(spkts)
  )
obj1   

# Objective 2 - sbytes Finding
obj2 <- data_subset2 %>%
  group_by(label) %>%
  summarise(
    mean_sbytes = mean(sbytes),
    median_sbytes = median(sbytes)
  )
obj2   

# 3.3.2 Charts

# Objective 1 - Visualisation of spkts
# Violin plot to show distribution and spread of spkts
ggplot(data_subset2, aes(x = factor(label), y = spkts)) +
  geom_violin(trim = TRUE, fill = "#A6BDD7", color = "black") +
  labs(title = "Distribution of spkts by label",
       x = "Label (0 = Normal, 1 = Attack)",
       y = "spkts")

# Boxplot to compare spkts directly
boxplot(spkts ~ label, data = data_subset2,
        main = "spkts by label",
        xlab = "Label (0 = Normal, 1 = Attack)",
        ylab = "spkts",
        col = "#5DA5DA")

# Objective 2 - Visualisation of sbytes
# Histogram on a log scale to show how sbytes is distributed
ggplot(data_subset2, aes(x = sbytes + 1, fill = factor(label))) +
  geom_histogram(alpha = 0.55, bins = 50, color = "black") +
  scale_fill_manual(values = c("0" = "#5DA5DA", "1" = "#F17C7C")) +
  scale_x_log10() +
  labs(title = "Histogram of sbytes (log scale)",
       x = "sbytes (log10 scale)",
       y = "Count",
       fill = "Label")

# Boxplot comparing sbytes on a log scale
ggplot(data_subset2, aes(x = factor(label), y = sbytes + 1, fill = factor(label))) +
  geom_boxplot(color = "black") +
  scale_fill_manual(values = c("0" = "#5DA5DA", "1" = "#F17C7C")) +
  scale_y_log10() +
  labs(title = "sbytes by label (log scale)",
       x = "Label (0 = Normal, 1 = Attack)",
       y = "sbytes (log10 scale)")

# 3.4. Hypothesis Testing

# I am using Wilcoxon tests because the data is skewed and not normally distributed.

# Objective 1 - spkts Hypothesis test
wilcox_spkts <- wilcox.test(spkts ~ label, data = data_subset2)
wilcox_spkts

# Objective 2 - sbytes Hypothesis test
wilcox_sbytes <- wilcox.test(sbytes ~ label, data = data_subset2)
wilcox_sbytes

#==============/END/==============


#Afnan Saleh Ahmed Al-Khawlani TP085536 

#############################################

#Import dataset
network_data <- read.csv( "/5. UNSW_NB15.csv", ## INSERT PATH HERE
  header = TRUE
)

str(network_data)
summary(network_data)

#########Data preparation #############################################

#Select relevant columns (dur and attack_cat)
obj1 <- network_data[, c("dur", "attack_cat")]

#Check missing values
sum(is.na(obj1$dur))
sum(is.na(obj1$attack_cat))

#Remove rows with missing values
obj1 <- na.omit(obj1)

#Check data types before conversion
str(obj1)

#Convert to correct types
obj1$attack_cat <- as.factor(obj1$attack_cat)
obj1$dur        <- as.numeric(obj1$dur)

#Check data types after conversion
str(obj1)

#Summary and category counts
summary(obj1$dur)
table(obj1$attack_cat)

#Check for zero durations
table(obj1$dur == 0)

###########################
# 2. Objective 1: Duration vs Attack Category
###########################

#Boxplot of duration by attack category
boxplot(dur ~ attack_cat,
        data = obj1,
        col  = "lightblue",
        main = "Flow Duration by Attack Category",
        xlab = "Attack Category",
        ylab = "Duration")

#Violin plot with log10(dur) for non-zero durations
library(ggplot2)

obj1_nonzero <- subset(obj1, dur > 0)
obj1_nonzero$log_dur <- log10(obj1_nonzero$dur)

summary(obj1)
summary(obj1_nonzero$log_dur)

ggplot(obj1_nonzero, aes(x = attack_cat, y = log_dur)) +
  geom_violin(fill = "skyblue", color = "black") +
  labs(title = "Log-transformed Flow Duration Across Attack Categories",
       x = "Attack Category",
       y = "log10(Duration)") +
  theme(axis.text.x = element_text(angle = 45, hjust = 1))

######## Hypothesis test for Objective 1 ##########
# H0: Flow duration does not differ between attack categories
# H1: Flow duration differs between attack categories

kruskal.test(dur ~ attack_cat, data = obj1)

##########################################################
#########################################
# Objective 2: Abnormal duration patterns
#########################################

q <- quantile(obj1$dur, probs = c(0.01, 0.99))
q

# 3.2 Create duration groups: short / normal / long
obj1$dur_group <- cut(
  obj1$dur,
  breaks = c(-Inf, q[1], q[2], Inf),
  labels = c("short", "normal", "long")
)

table(obj1$dur_group, obj1$attack_cat)

# 3.3 Combine short + long into 'extreme'
obj1$extreme_flag <- ifelse(obj1$dur_group == "normal", "normal", "extreme")

tab_extreme <- table(obj1$extreme_flag, obj1$attack_cat)
tab_extreme

chisq.test(tab_extreme)


#==============/END/==============

#Muhammad Aayan Ul Haq TP085049 

# loading libraries
library(proc)
library(tidyverse)
library(ggplot2)
library(dplyr)

# loading the unsw-nb15 dataset
network_data <- read_csv("/5. UNSW_NB15.csv") ## INSERT PATH HERE

# previewing structure and first few rows
glimpse(network_data)
head(network_data)

# creating a subset with only the variables i am analysing
data <- network_data %>%
  select(tcprtt, synack, label)

# checking for missing values in each column
missing <- data %>%
  summarise(across(everything(), ~ sum(is.na(.))))
missing

# violin plot to show the full distribution shape of tcprtt
ggplot(data, aes(x = "", y = tcprtt)) +
  geom_violin(fill = "red") +
  coord_cartesian(ylim = c(0, 0.35)) +
  labs(title = "violin plot of tcprtt", x = "distribution", y = "tcprtt")

# violin plot for synack distribution shape
ggplot(data, aes(x = "", y = synack)) +
  geom_violin(fill = "green") +
  coord_cartesian(ylim = c(0, 0.20)) +
  labs(title = "violin plot of synack", x = "distribution", y = "synack")

# boxplot to detect outliers in tcprtt
ggplot(data, aes(x = "", y = tcprtt)) +
  geom_boxplot(fill = "pink") +
  coord_cartesian(ylim = c(0, 0.5)) +
  labs(title = "boxplot of tcprtt (outlier detection)", x = "distribution", y = "tcprtt")

# boxplot to detect outliers in synack
ggplot(data, aes(x = "", y = synack)) +
  geom_boxplot(fill = "lightgreen") +
  coord_cartesian(ylim = c(0, 0.5)) +
  labs(title = "boxplot of synack (outlier detection)", x = "distribution", y = "synack")

# checking structure and data types of the subset
str(data)
sapply(data, class)
sapply(data, is.numeric)

# checking class distribution of label (0 = normal, 1 = attack)
unique(data$label)
table(data$label)

# checking for negative values (should not exist in timing features)
sum(data$tcprtt < 0)
sum(data$synack < 0)

# checking how many values are exactly zero
sum(data$tcprtt == 0)
sum(data$synack == 0)

# summary statistics for timing variables
summary(data[, c("tcprtt", "synack")])

# optional scaling of timing features
scaled_data <- scale(data[, c("tcprtt", "synack")])

# generating a violin plot again for tcprtt to show distribution clearly
ggplot(data, aes(x = "distribution", y = tcprtt)) +
  geom_violin(fill = "red") +
  coord_cartesian(ylim = c(0, 0.35)) +
  labs(title = "violin plot of tcprtt", x = "", y = "tcprtt")

# boxplot again for tcprtt to visualise outliers more clearly
ggplot(data, aes(x = "distribution", y = tcprtt)) +
  geom_boxplot(fill = "pink") +
  coord_cartesian(ylim = c(0, 0.5)) +
  labs(title = "boxplot of tcprtt (outlier detection)", x = "", y = "tcprtt")

# histogram to show frequency distribution of tcprtt
ggplot(data, aes(x = tcprtt)) +
  geom_histogram(bins = 60, fill = "grey", color = "black") +
  labs(title = "histogram of tcprtt", x = "tcprtt", y = "frequency")

# histogram to show frequency distribution of synack
ggplot(data, aes(x = synack)) +
  geom_histogram(bins = 60, fill = "gray", color = "black") +
  labs(title = "histogram of synack", x = "synack", y = "frequency")

# hypothesis testing using t-test (parametric)
t.test(tcprtt ~ label, data = data)
t.test(synack ~ label, data = data)

# hypothesis testing using wilcox test (non-parametric)
wilcox.test(tcprtt ~ label, data = data)
wilcox.test(synack ~ label, data = data)

# logistic regression model to classify normal vs attack traffic
model <- glm(label ~ tcprtt + synack, data = data, family = binomial)

# viewing model significance and coefficients
summary(model)

# generating predicted probabilities from the model
data$predicted_prob <- predict(model, type = "response")

# converting probabilities into classes (0 or 1) using 0.5 threshold
data$predicted_label <- ifelse(data$predicted_prob > 0.5, 1, 0)

# computing roc curve to evaluate model performance
roc_curve <- roc(data$label, data$predicted_prob)

# plotting roc curve to show true positive vs false positive rate
plot(roc_curve, main = "roc curve for logistic regression model")

# calculating auc (area under curve) to summarise performance
auc(roc_curve)

#==============/END/==============
